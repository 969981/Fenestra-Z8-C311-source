/* SPDX-License-Identifier: GPL-3.0-only */
#include "post_lut_worker.h"
#include "post_lut_codec.h"
#include "../../modules/jpeg_lut/cube_frame.h"
#include "post_lut_card.h"
#include "fenestra_machine.h"
#include "fenestra_memory.h"
#include "fenestra_sha256.h"

#ifdef FX_POST_LUT_TEST
extern void *post_lut_test_native(uintptr_t);
extern int post_lut_test_dma(uintptr_t, size_t);
#define FN(address, type) ((type)post_lut_test_native(address))
#else
#define FN(address, type) ((type)(uintptr_t)(address))
#endif

#define CARD_DRIVE FN(0x401d450c, char (*)(void))
#define CARD_OPEN FN(0x402dd4f8, int32_t (*)(const char *, uint32_t, uint32_t))
#define CARD_CLOSE FN(0x402dd558, uint32_t (*)(int32_t))
#define CARD_READ FN(0x401d3ba0, uint32_t (*)(int32_t, void *, uint32_t, uint32_t *))
#define CARD_WRITE FN(0x402dd78c, uint32_t (*)(int32_t, const void *, uint32_t, uint32_t *, uint32_t))
#define CARD_SEEK FN(0x402dd8e8, uint32_t (*)(int32_t, int64_t, uint32_t, uint64_t *))
#define CARD_CLEAN FN(0x401b7668, FxResult (*)(void *, uintptr_t, uint32_t, uint32_t))
#define DIR_OPEN FN(0x402ddc6c, uint32_t (*)(const char *, int32_t *))
#define DIR_CLOSE FN(0x402ddd6c, uint32_t (*)(int32_t))
#define DCF_GET FN(0x4085a8e0, uintptr_t (*)(uint32_t))
#define DCF_NAME FN(0x4085bfe0, const uint8_t *(*)(uintptr_t))
#define DCF_PUT FN(0x4085aa7c, void (*)(uintptr_t))
#define HEAP_ALLOC FN(0x40d2c408, void *(*)(uint32_t, uint32_t))
#define HEAP_FREE FN(0x40d2c448, void (*)(void *))
#define TASK_CREATE FN(0x40185064, int32_t (*)(const PostTask *))
#define TASK_RESUME FN(0x401855e0, int32_t (*)(int32_t))
#define TASK_DELETE FN(0x4018543c, int32_t (*)(int32_t))
#define TASK_DELAY FN(0x40187b00, int32_t (*)(uint32_t))

#define NATIVE_MISSING UINT32_C(0x80000010)
enum {
    IO_BYTES = 65536, LOOK_CACHE_BYTES = CUBE_FRAME_CACHE_WORDS * sizeof(uint32_t),
    WORKER_STACK_BYTES = 12288, RETRY_MS = 1000, SOURCE_PATH_BYTES = 33,
    JOB_FLAT_OUTPUT = 1u, JOB_BOUND_LOOK = 2u, MAX_TEMP_ATTEMPTS = 16,
    POST_OP_DCF = 15, POST_OP_SEEK, POST_OP_ALLOC
};
enum { POST_IDLE, POST_ACTIVE, POST_STOPPING, POST_STOPPED };

typedef struct {
    uint32_t attributes, reserved;
    uintptr_t context, entry;
    uint32_t priority, reserved2;
    uint64_t stack_bytes;
    uintptr_t stack;
    uint32_t processor, affinity;
} PostTask;

typedef struct {
    uint64_t token;
    char drive;
    char path[FX_Z8_LUT_PATH_BYTES];
    uint8_t digest[32];
} PostChoice;

typedef struct { int32_t fd; } PostFile;
typedef struct { void *raw; uint8_t *base; } PostAllocation;

typedef struct {
    FxZ8LutIoGate *gate;
    int32_t task_id;
    uint32_t mount, epoch, quarantined_mount;
    char drive;
    uint8_t loaded, flat, cache_valid;
    uint64_t next_try, acknowledge;
    PostAllocation bounce_memory, codec_memory, cache_memory;
    uint32_t *cache;
    JpegCube *cube;
    uint8_t look_sha[32];
    FxZ8PostLutFifo fifo;
    FxZ8PostLutCursor cursor;
    FxZ8PostLutJournalInfo journal;
    uint8_t wire[FX_Z8_POST_LUT_JOURNAL_BYTES];
} PostWorker;

typedef struct {
    PostFile source, temp;
    FxSha256 source_hash;
    uint64_t bytes_out;
    FxResult rc;
} PostStream;

_Static_assert(sizeof(PostTask) == 56 && offsetof(PostTask, priority) == 24, "RTOS task ABI");
_Static_assert(sizeof(PhotoPostLutWorkerMetrics) == 72 &&
               offsetof(PhotoPostLutWorkerMetrics, dma_bounce_addr) == 64, "Plan A telemetry ABI");
_Static_assert(FX_Z8_LUT_PATH_BYTES == 64, "journal selection field layout");

_Alignas(64) PhotoPostLutWorkerMetrics photo_post_lut_worker_metrics
    __attribute__((section(".post_worker_metrics"))) = {
        .magic = PHOTO_POST_LUT_WORKER_MAGIC, .version = 1, .bytes = sizeof(PhotoPostLutWorkerMetrics),
    };
static PostWorker worker __attribute__((section(".post_worker_bss")));
static PostChoice choices[FX_Z8_POST_LUT_QUEUE_CAPACITY + 2u] __attribute__((section(".post_worker_bss")));
static atomic_flag choice_lock = ATOMIC_FLAG_INIT;
static _Atomic uint32_t run_state = POST_STOPPED;
static _Alignas(64) uint8_t worker_stack[WORKER_STACK_BYTES] __attribute__((section(".post_worker_stack"), used));

#define METRIC(f) photo_post_lut_worker_metrics.f
#define REPORT(f, v) atomic_store_explicit(&METRIC(f), (v), memory_order_relaxed)
#define COUNT(f, n) atomic_fetch_add_explicit(&METRIC(f), (n), memory_order_relaxed)

FxResult photo_post_lut_select(char drive, const char *path, uint32_t token, const uint8_t digest[32]) {
    if (!token || !path || !path[0]) return FX_OK;
    if ((drive != 'A' && drive != 'B') || !digest || !fx_z8_lut_path(path)) return FX_ARGUMENT;
    if (atomic_flag_test_and_set_explicit(&choice_lock, memory_order_acquire)) return FX_BUSY;
    uint64_t held[FX_Z8_POST_LUT_QUEUE_CAPACITY + 1u];
    int count = photo_post_lut_generations(held);
    PostChoice *choice = NULL;
    for (size_t i = 0; count >= 0 && i < sizeof(choices) / sizeof(choices[0]) && !choice; ++i) {
        int in_use = 0;
        for (int j = 0; choices[i].token && j < count; ++j) in_use |= choices[i].token == held[j];
        if (!in_use) choice = &choices[i];
    }
    if (!choice) {
        atomic_flag_clear_explicit(&choice_lock, memory_order_release);
        return FX_BUSY;
    }
    choice->token = token & ~1u;
    choice->drive = drive;
    memset(choice->path, 0, sizeof(choice->path));
    for (unsigned i = 0; path[i]; ++i) choice->path[i] = path[i];
    memcpy(choice->digest, digest, sizeof(choice->digest));
    atomic_flag_clear_explicit(&choice_lock, memory_order_release);
    return FX_OK;
}

static FxResult get_choice(uint64_t generation, PostChoice *out) {
    if (!generation) return FX_EMPTY;
    if (atomic_flag_test_and_set_explicit(&choice_lock, memory_order_acquire)) return FX_BUSY;
    FxResult rc = FX_STALE;
    for (size_t i = 0; i < sizeof(choices) / sizeof(choices[0]); ++i) {
        if (choices[i].token != generation) continue;
        *out = choices[i];
        rc = FX_OK;
        break;
    }
    atomic_flag_clear_explicit(&choice_lock, memory_order_release);
    return rc;
}

/* Preserve the M1 RAM ABI and the bank size. On disk the worker reuses
 * notification fields and the unused DCF tail for the bound LUT pathname. */
static void bind_choice(FxZ8PostLutJob *job, const PostChoice *choice) {
    const char *p = choice->path;
    memcpy(&job->capture_sequence, p, 8);
    memcpy(&job->timestamp_24mhz, p + 8, 8);
    memcpy(&job->event_id, p + 16, 4);
    memcpy(&job->notification_aux, p + 20, 4);
    memcpy(job->related_slot, p + 24, 12);
    memcpy(job->source_path + SOURCE_PATH_BYTES, p + 36, 28);
    job->source_path[63] = choice->drive;
    memcpy(job->lut_sha256, choice->digest, 32);
    job->flags |= JOB_BOUND_LOOK;
}

static FxResult get_bound_choice(const FxZ8PostLutJob *job, PostChoice *choice) {
    if (!(job->flags & JOB_BOUND_LOOK)) return FX_INTEGRITY;
    char *p = choice->path;
    memcpy(p, &job->capture_sequence, 8);
    memcpy(p + 8, &job->timestamp_24mhz, 8);
    memcpy(p + 16, &job->event_id, 4);
    memcpy(p + 20, &job->notification_aux, 4);
    memcpy(p + 24, job->related_slot, 12);
    memcpy(p + 36, job->source_path + SOURCE_PATH_BYTES, 28);
    choice->drive = job->source_path[63];
    memcpy(choice->digest, job->lut_sha256, 32);
    return (choice->drive == 'A' || choice->drive == 'B') && p[63] == 0 &&
           fx_z8_lut_path(p) ? FX_OK : FX_INTEGRITY;
}

static FxResult native_failure(uint32_t op, uint32_t status, FxResult result) {
    REPORT(last_card_op, op);
    REPORT(last_native_status, status);
#ifndef FX_POST_LUT_TEST
    fx_z8_lut_card_failure(op, status, worker.drive, worker.epoch);
#endif
    return result;
}

static int on_mount(void) {
    return worker.mount && worker.mount == fx_z8_lut_io_mount(worker.gate);
}

static int stopping(void) {
    return atomic_load_explicit(&run_state, memory_order_acquire) != POST_ACTIVE ||
           fx_z8_lut_io_epoch(worker.gate) != worker.epoch;
}

static FxResult ready_for_io(int yield) {
    if (stopping()) return FX_INTERRUPTED;
    if (yield && TASK_DELAY(1u)) return FX_INTERRUPTED;
    while (!stopping() && on_mount() && worker.quarantined_mount != worker.mount) {
        if (photo_card_quiet()) return CARD_DRIVE() == worker.drive ? FX_OK : FX_STALE;
        if (TASK_DELAY(2u)) return FX_INTERRUPTED;
    }
    return stopping() ? FX_INTERRUPTED : FX_STALE;
}

static FxResult reference(void) {
    FxResult rc = ready_for_io(0);
    if (rc != FX_OK) return rc;
    return fx_z8_lut_io_take(worker.gate, worker.epoch) ? FX_OK : FX_INTERRUPTED;
}

static uint8_t *allocate(PostAllocation *a, size_t bytes) {
    if (a->base) return a->base;
    a->raw = HEAP_ALLOC((uint32_t)(bytes + 63u), 0);
    if (!a->raw) return NULL;
    uintptr_t aligned = ((uintptr_t)a->raw + 63u) & ~(uintptr_t)63u;
#ifdef FX_POST_LUT_TEST
    int valid = post_lut_test_dma(aligned, bytes);
#else
    int valid = aligned >= UINT64_C(0xa00000000) && aligned < UINT64_C(0xa40000000) &&
                bytes <= UINT64_C(0xa40000000) - aligned;
#endif
    if (!valid) {
        HEAP_FREE(a->raw);
        a->raw = NULL;
        return NULL;
    }
    a->base = (uint8_t *)aligned;
    return a->base;
}

static void free_allocation(PostAllocation *a) {
    if (a->raw) HEAP_FREE(a->raw);
    *a = (PostAllocation){0};
}

static void free_workspace(void) {
    free_allocation(&worker.bounce_memory);
    free_allocation(&worker.codec_memory);
    free_allocation(&worker.cache_memory);
    worker.cache = NULL;
    worker.cube = NULL;
    worker.cache_valid = 0;
    REPORT(dma_bounce_addr, 0);
    REPORT(workspace_active_bytes, 0);
}

static FxResult ensure_bounce(void) {
    if (!allocate(&worker.bounce_memory, IO_BYTES)) return native_failure(POST_OP_ALLOC, 0, FX_BUDGET);
    REPORT(dma_bounce_addr, (uintptr_t)worker.bounce_memory.base);
    if (!worker.cube) REPORT(workspace_active_bytes, IO_BYTES);
    return FX_OK;
}

static FxResult ensure_codec(void) {
    if (worker.cube) return FX_OK;
    size_t codec_bytes = (post_lut_workspace_size() + 63u) & ~(size_t)63u;
    uint8_t *codec = allocate(&worker.codec_memory, codec_bytes + sizeof(JpegCube));
    if (!codec) return native_failure(POST_OP_ALLOC, 0, FX_BUDGET);
    /* The same exact interpolation is available without the optional
     * acceleration table when the general heap is fragmented. */
    worker.cache = (uint32_t *)allocate(&worker.cache_memory, LOOK_CACHE_BYTES);
    worker.cube = (JpegCube *)(codec + codec_bytes);
    REPORT(workspace_active_bytes, IO_BYTES + codec_bytes + sizeof(JpegCube) +
           (worker.cache ? LOOK_CACHE_BYTES : 0u));
    return FX_OK;
}

static int native_fd(int32_t fd) {
    return fd >= 0 && (uint32_t)fd >> 16 <= 1u && ((uint32_t)fd & 0xffffu) <= 0x1du;
}

static FxResult open_file(const char *path, uint32_t flags, PostFile *file) {
    FxResult rc = reference();
    if (rc != FX_OK) return rc;
    REPORT(last_card_op, FX_Z8_HB_CARD_OPEN);
    int32_t fd = CARD_OPEN(path, flags, 0);
    REPORT(last_native_status, (uint32_t)fd);
    if (native_fd(fd)) {
        file->fd = fd;
        return FX_OK; /* retain the gate reference until close */
    }
    fx_z8_lut_io_drop(worker.gate);
    if ((uint32_t)fd == NATIVE_MISSING) return FX_EMPTY;
    if (fd >= 0) worker.quarantined_mount = worker.mount;
    return native_failure(FX_Z8_HB_CARD_OPEN, (uint32_t)fd, FX_IO);
}

static int same_mount(void) {
    return on_mount() && CARD_DRIVE() == worker.drive;
}

static FxResult retire_file(PostFile *file) {
    int owns = same_mount();
    REPORT(last_card_op, owns ? FX_Z8_HB_CARD_CLOSE : FX_Z8_HB_CLOSE_OWNER);
    uint32_t status = owns ? CARD_CLOSE(file->fd) : (uint32_t)FX_STALE;
    REPORT(last_native_status, status);
    file->fd = -1;
    fx_z8_lut_io_drop(worker.gate);
    if (!status) return FX_OK;
    worker.quarantined_mount = worker.mount;
    return native_failure(owns ? FX_Z8_HB_CARD_CLOSE : FX_Z8_HB_CLOSE_OWNER, status, FX_CLOSE);
}

static FxResult close_file(PostFile *file, FxResult rc) {
    if (file->fd < 0) return rc;
    /* OFF revokes waits, then retires only the open handle on this mount. */
    FxResult wait = ready_for_io(0);
    FxResult close = retire_file(file);
    return close != FX_OK ? close : rc != FX_OK ? rc : wait;
}

static FxResult seek_file(PostFile *file, uint64_t offset, uint32_t whence, uint64_t *actual) {
    FxResult rc = ready_for_io(0);
    if (rc != FX_OK) return rc;
    if (offset > INT64_MAX) return FX_BOUNDS;
    REPORT(last_card_op, POST_OP_SEEK);
    uint32_t status = CARD_SEEK(file->fd, (int64_t)offset, whence, actual);
    REPORT(last_native_status, status);
    return status == 1 && (whence || *actual == offset) ? FX_OK :
           native_failure(POST_OP_SEEK, status, FX_IO);
}

static FxResult transfer(PostFile *file, void *buffer, uint32_t bytes, uint32_t *done, int write) {
    *done = 0;
    if (!bytes || bytes > IO_BYTES) return FX_BOUNDS;
    FxResult rc = ready_for_io(1);
    if (rc != FX_OK) return rc;
    uint8_t *bounce = worker.bounce_memory.base;
    uint32_t extent = (bytes + 63u) & ~63u;
    if (write && buffer != bounce) memcpy(bounce, buffer, bytes);
    rc = CARD_CLEAN(NULL, (uintptr_t)bounce, extent, write ? FX_MACHINE_CLEAN : FX_MACHINE_CLEAN_INVALIDATE);
    if (rc != FX_OK) return native_failure(FX_Z8_HB_CARD_CLEAN, rc, FX_IO);
    rc = ready_for_io(0);
    if (rc != FX_OK) return rc;
    uint32_t op = write ? FX_Z8_HB_CARD_WRITE : FX_Z8_HB_CARD_READ;
    REPORT(last_card_op, op);
    uint32_t status = write ? CARD_WRITE(file->fd, bounce, bytes, done, 0) : CARD_READ(file->fd, bounce, bytes, done);
    REPORT(last_native_status, status);
    if (status || *done > bytes || (write && !*done)) return native_failure(op, status, FX_IO);
    if (write) return FX_OK;
    /* The cold-retry3 read adapter copies into this buffer with the CPU. */
    rc = CARD_CLEAN(NULL, (uintptr_t)bounce, extent, FX_MACHINE_CLEAN_INVALIDATE);
    if (rc != FX_OK) return native_failure(FX_Z8_HB_CARD_CLEAN, rc, FX_IO);
    if (buffer != bounce) memcpy(buffer, bounce, *done);
    return FX_OK;
}

static FxResult write_all(PostFile *file, const void *buffer, uint32_t bytes) {
    const uint8_t *p = buffer;
    for (uint32_t done = 0; bytes; bytes -= done, p += done) {
        FxResult rc = transfer(file, (void *)p, bytes > IO_BYTES ? IO_BYTES : bytes, &done, 1);
        if (rc != FX_OK) return rc;
    }
    return FX_OK;
}

static int admitted_mutation(void) {
    return !stopping() && same_mount() && photo_card_quiet();
}

static FxResult mutate_absent(const char *path, const char *from, PostFile *create) {
    FxResult rc = reference();
    if (rc != FX_OK) return rc;
    uint32_t op = from ? FX_Z8_HB_CARD_RENAME : FX_Z8_HB_CARD_OPEN;
    REPORT(last_card_op, op);
    int32_t fd = -1;
    uint32_t status = photo_post_lut_mutate_absent(path, from, &fd, admitted_mutation, same_mount);
    REPORT(last_native_status, status);
    if (!status && create && native_fd(fd)) {
        create->fd = fd;
        return FX_OK;
    }
    fx_z8_lut_io_drop(worker.gate);
    if (fd >= 0) {
        worker.quarantined_mount = worker.mount;
        return native_failure(FX_Z8_HB_CLOSE_OWNER, status, FX_CLOSE);
    }
    if (status == PHOTO_POST_CARD_DEFERRED) return stopping() ? FX_INTERRUPTED : FX_BUSY;
    if (status == PHOTO_POST_CARD_COLLISION) return FX_STATE;
    return status || create ? native_failure(op, status, FX_IO) : FX_OK;
}

static FxResult file_sha(const char *path, uint64_t required_size, uint8_t digest[32]) {
    PostFile file = {-1};
    FxResult rc = open_file(path, 0, &file);
    uint64_t size = 0, actual, position = 0;
    if (rc == FX_OK) rc = seek_file(&file, 0, 2, &size);
    if (rc == FX_OK && required_size && size != required_size) rc = FX_INTEGRITY;
    if (rc == FX_OK) rc = seek_file(&file, 0, 0, &actual);
    FxSha256 sha;
    fx_sha256_init(&sha);
    while (rc == FX_OK && position < size) {
        uint32_t bytes = size - position > IO_BYTES ? IO_BYTES : (uint32_t)(size - position), done;
        rc = transfer(&file, worker.bounce_memory.base, bytes, &done, 0);
        if (rc == FX_OK && !done) rc = FX_INTEGRITY;
        if (rc == FX_OK) rc = fx_sha256_update(&sha, worker.bounce_memory.base, done);
        position += done;
    }
    if (rc == FX_OK) {
        rc = seek_file(&file, 0, 2, &actual);
        if (rc == FX_OK && actual != size) rc = FX_INTEGRITY;
    }
    rc = close_file(&file, rc);
    if (rc == FX_OK) fx_sha256_final(&sha, digest);
    return rc;
}

static FxResult directory_mode(void) {
    char path[] = "X:\\FENESTRA\\GRADE";
    path[0] = worker.drive;
    FxResult rc = reference();
    if (rc != FX_OK) return rc;
    int32_t directory = -1;
    REPORT(last_card_op, FX_Z8_HB_DIR_OPEN);
    uint32_t status = DIR_OPEN(path, &directory);
    REPORT(last_native_status, status);
    if (!status) {
        rc = ready_for_io(0);
        int owns = same_mount();
        REPORT(last_card_op, owns ? FX_Z8_HB_DIR_CLOSE : FX_Z8_HB_CLOSE_OWNER);
        uint32_t close = owns ? DIR_CLOSE(directory) : (uint32_t)FX_STALE;
        REPORT(last_native_status, close);
        if (close) {
            worker.quarantined_mount = worker.mount;
            rc = native_failure(owns ? FX_Z8_HB_DIR_CLOSE : FX_Z8_HB_CLOSE_OWNER, close, FX_CLOSE);
        }
    } else if (status == NATIVE_MISSING) worker.flat = 1;
    else rc = native_failure(FX_Z8_HB_DIR_OPEN, status, FX_IO);
    fx_z8_lut_io_drop(worker.gate);
    return rc;
}

static void journal_path(uint32_t bank, char path[23]) {
    memcpy(path, "X:\\FENESTRA\\PLUTQ0.BIN", 23);
    path[0] = worker.drive;
    path[17] = (char)('0' + bank);
}

static FxResult read_bank(uint32_t bank) {
    char path[23];
    journal_path(bank, path);
    PostFile file = {-1};
    FxResult rc = open_file(path, 0, &file);
    uint64_t size, ignored;
    if (rc == FX_OK) rc = seek_file(&file, 0, 2, &size);
    if (rc == FX_OK && size != sizeof(worker.wire)) rc = FX_INTEGRITY;
    if (rc == FX_OK) rc = seek_file(&file, 0, 0, &ignored);
    uint32_t offset = 0;
    while (rc == FX_OK && offset < sizeof(worker.wire)) {
        uint32_t done;
        rc = transfer(&file, worker.wire + offset, sizeof(worker.wire) - offset, &done, 0);
        if (rc == FX_OK && !done) rc = FX_INTEGRITY;
        offset += done;
    }
    return close_file(&file, rc);
}

static uint32_t pending_count(void) {
    uint32_t pending = 0;
    for (uint32_t i = 0; i < worker.cursor.count; ++i)
        if (worker.fifo.records[i].state < FX_Z8_POST_LUT_DONE) ++pending;
    return pending;
}

static FxResult load_journal(void) {
    memset(&worker.cursor, 0, sizeof(worker.cursor));
    memset(&worker.fifo, 0, sizeof(worker.fifo));
    memset(&worker.journal, 0, sizeof(worker.journal));
    for (uint32_t bank = 0; bank < 2; ++bank) {
        FxResult rc = read_bank(bank);
        if (rc == FX_EMPTY || rc == FX_INTEGRITY) continue;
        if (rc != FX_OK) return rc;
        FxZ8PostLutJournalInfo info;
        if (fx_z8_post_lut_journal_verify(worker.wire, sizeof(worker.wire), bank, &info) &&
            info.generation > worker.journal.generation)
            (void)fx_z8_post_lut_journal_decode(worker.wire, sizeof(worker.wire), bank,
                                               &worker.fifo, &worker.cursor, &worker.journal);
    }
    if (!worker.cursor.next_sequence) worker.cursor.next_sequence = 1;
    COUNT(jobs_replayed, pending_count());
    worker.loaded = 1;
    return FX_OK;
}

static FxResult store_journal(void) {
    FxZ8PostLutJournalInfo next, readback;
    if (!fx_z8_post_lut_journal_next(worker.journal.generation ? &worker.journal : NULL, &next) ||
        !fx_z8_post_lut_journal_encode(&worker.fifo, &worker.cursor, &next, worker.wire, sizeof(worker.wire)))
        return FX_INTEGRITY;
    char path[23];
    journal_path(next.bank, path);
    PostFile file = {-1};
    /* Replace the inactive bank only. 0x200 truncates orphaned tails. */
    FxResult rc = open_file(path, 0x301, &file);
    if (rc == FX_OK) rc = write_all(&file, worker.wire, sizeof(worker.wire));
    rc = close_file(&file, rc);
    if (rc == FX_OK) rc = read_bank(next.bank);
    if (rc == FX_OK && (!fx_z8_post_lut_journal_verify(worker.wire, sizeof(worker.wire), next.bank, &readback) ||
                        readback.generation != next.generation || readback.count != worker.cursor.count ||
                        readback.next_sequence != worker.cursor.next_sequence)) rc = FX_INTEGRITY;
    if (rc == FX_OK) worker.journal = readback;
    else worker.loaded = 0;
    return rc;
}

static int valid_source(const char *path, char volume, uint32_t length) {
    if (length < 14 || length >= SOURCE_PATH_BYTES || path[0] != volume ||
        memcmp(path + 1, ":\\DCIM\\", 7) || path[length - 4] != '.' ||
        (path[length - 3] | 32) != 'j' || (path[length - 2] | 32) != 'p' ||
        (path[length - 1] | 32) != 'g') return 0;
    unsigned slash = 0;
    for (uint32_t i = 8; i < length - 4; ++i) {
        char c = path[i];
        if (c == '\\' && i != 8 && i != length - 5 && !slash) { slash = 1; continue; }
        if ((c >= '0' && c <= '9') || ((c | 32) >= 'a' && (c | 32) <= 'z') ||
            c == '_' || c == '-') continue;
        return 0;
    }
    return slash;
}

static FxResult resolve_source(FxZ8PostLutJob *job) {
    FxResult rc = reference();
    if (rc != FX_OK) return rc;
    uintptr_t object = DCF_GET(job->packed_file_id);
    uint32_t length = 0;
    if (object) {
        const uint8_t *name = DCF_NAME(object);
        if (name) {
            memcpy(&length, name + 0x20, sizeof(length));
            if (length < SOURCE_PATH_BYTES) memcpy(job->source_path, name, length);
        }
        DCF_PUT(object);
    }
    fx_z8_lut_io_drop(worker.gate);
    if (!valid_source(job->source_path, job->volume, length))
        return native_failure(POST_OP_DCF, length, FX_INTEGRITY);
    job->source_path[length] = 0;
    return FX_OK;
}

static void output_paths(const FxZ8PostLutJob *job, char final[48], char temp[48]) {
    static const char digits[] = "0123456789ABCDEF";
    (void)fx_z8_post_lut_output_path(job->volume, job->output_id, final);
    unsigned start = 18;
    if (job->flags & JOB_FLAT_OUTPUT) {
        for (unsigned i = 0; i < 21; ++i) final[16 + i] = final[18 + i];
        memcpy(final + 12, "GRD_", 4);
        start = 16;
    }
    unsigned ext = start + 16;
    memcpy(temp, final, ext);
    temp[ext++] = '_';
    temp[ext++] = digits[(job->retry_count >> 4) & 15u];
    temp[ext++] = digits[job->retry_count & 15u];
    memcpy(temp + ext, ".TMP", 5);
}

static uint64_t output_id(const FxZ8PostLutJob *job) {
    uint8_t digest[32];
    FxSha256 sha;
    fx_sha256_init(&sha);
    (void)fx_sha256_update(&sha, job->source_sha256, 32);
    (void)fx_sha256_update(&sha, job->lut_sha256, 32);
    (void)fx_sha256_update(&sha, job->source_path, sizeof(job->source_path));
    fx_sha256_final(&sha, digest);
    uint64_t id;
    memcpy(&id, digest, sizeof(id));
    return id ? id : 1;
}

static int journal_space(void) {
    if (worker.cursor.count < FX_Z8_POST_LUT_QUEUE_CAPACITY) return 1;
    for (uint32_t i = 0; i < worker.cursor.count; ++i) {
        if (worker.fifo.records[i].state < FX_Z8_POST_LUT_DONE) continue;
        for (; i + 1 < worker.cursor.count; ++i) worker.fifo.records[i] = worker.fifo.records[i + 1];
        --worker.cursor.count;
        return 1;
    }
    return 0;
}

static FxResult intake(FxZ8PostLutJob *job) {
    PostChoice choice;
    FxResult rc = get_choice(job->lut_generation, &choice);
    if (rc == FX_OK && !job->expected_source_length) rc = FX_INTEGRITY;
    if (rc == FX_OK) rc = resolve_source(job);
    if (rc == FX_OK) rc = file_sha(job->source_path, job->expected_source_length, job->source_sha256);
    if (rc != FX_OK) return rc;
    bind_choice(job, &choice);
    job->output_id = output_id(job);
    if (worker.flat) job->flags |= JOB_FLAT_OUTPUT;
    for (uint32_t i = 0; i < worker.cursor.count; ++i)
        if (worker.fifo.records[i].output_id == job->output_id) return FX_OK;
    if (!journal_space()) return FX_BUSY;
    job->sequence = worker.cursor.next_sequence ? worker.cursor.next_sequence : 1;
    if (job->sequence == UINT64_MAX) return FX_BUDGET;
    worker.cursor.next_sequence = job->sequence + 1u;
    fx_z8_post_lut_job_seal(job);
    worker.fifo.records[worker.cursor.count++] = *job;
    rc = store_journal();
    if (rc == FX_OK) COUNT(jobs_enqueued, 1);
    return rc == FX_INTEGRITY ? FX_IO : rc;
}

static FxResult load_cube(FxZ8PostLutJob *job) {
    PostChoice choice;
    FxResult rc = get_bound_choice(job, &choice);
    if (rc != FX_OK) return rc;
    rc = ensure_codec();
    if (rc != FX_OK) return rc;
    if (worker.cache_valid && !memcmp(worker.look_sha, choice.digest, 32)) return FX_OK;
    worker.cache_valid = 0;
    char path[PHOTO_PATH_BYTES], line[CUBE_LINE];
    photo_card_path(choice.drive, choice.path, path);
    PostFile file = {-1};
    rc = open_file(path, 0, &file);
    jpeg_cube_init(worker.cube);
    FxSha256 sha;
    fx_sha256_init(&sha);
    uint32_t used = 0, bytes = 0;
    while (rc == FX_OK) {
        uint32_t done;
        rc = transfer(&file, worker.bounce_memory.base, IO_BYTES, &done, 0);
        if (rc != FX_OK || !done) break;
        if (done > CUBE_MAX_BYTES - bytes) { rc = FX_INTEGRITY; break; }
        bytes += done;
        (void)fx_sha256_update(&sha, worker.bounce_memory.base, done);
        for (uint32_t i = 0; i < done && rc == FX_OK; ++i) {
            char c = (char)worker.bounce_memory.base[i];
            if (c == '\n') {
                line[used] = 0;
                char *text = line;
                if (bytes - done + i == used && used >= 3u && (uint8_t)line[0] == 0xef &&
                    (uint8_t)line[1] == 0xbb && (uint8_t)line[2] == 0xbf) text += 3;
                if (!jpeg_cube_line(worker.cube, text)) rc = FX_INTEGRITY;
                used = 0;
            } else if (!c || used == sizeof(line) - 1) rc = FX_INTEGRITY;
            else line[used++] = c;
        }
    }
    line[used] = 0;
    uint8_t digest[32];
    fx_sha256_final(&sha, digest);
    if (rc == FX_OK && ((used && !jpeg_cube_line(worker.cube, line)) || !jpeg_cube_finish(worker.cube) ||
                         memcmp(digest, choice.digest, 32))) rc = FX_INTEGRITY;
    rc = close_file(&file, rc);
    if (rc != FX_OK) return rc;
    if (worker.cache)
        for (uint32_t i = 0; i < LOOK_CACHE_BYTES; i += IO_BYTES) {
            if (ready_for_io(1) != FX_OK) return FX_INTERRUPTED;
            memset((uint8_t *)worker.cache + i, 0, IO_BYTES);
        }
    memcpy(worker.look_sha, digest, 32);
    worker.cache_valid = 1;
    return FX_OK;
}

static int32_t stream_read(void *context, uint8_t *buffer, uint32_t size) {
    PostStream *stream = context;
    uint32_t done;
    stream->rc = transfer(&stream->source, buffer, size, &done, 0);
    if (stream->rc == FX_OK) stream->rc = fx_sha256_update(&stream->source_hash, buffer, done);
    return stream->rc == FX_OK ? (int32_t)done : -1;
}

static int32_t stream_write(void *context, const uint8_t *buffer, uint32_t size) {
    PostStream *stream = context;
    uint32_t done;
    stream->rc = transfer(&stream->temp, (void *)buffer, size, &done, 1);
    if (stream->rc != FX_OK) return -1;
    stream->bytes_out += done;
    return (int32_t)done;
}

static int stream_patch(void *context, uint64_t offset, const uint8_t *buffer, uint32_t bytes) {
    PostStream *stream = context;
    uint64_t actual;
    stream->rc = seek_file(&stream->temp, offset, 0, &actual);
    if (stream->rc == FX_OK) stream->rc = write_all(&stream->temp, buffer, bytes);
    if (stream->rc == FX_OK) stream->rc = seek_file(&stream->temp, stream->bytes_out, 0, &actual);
    return stream->rc != FX_OK;
}

static int stream_cancel(void *context) {
    PostStream *stream = context;
    stream->rc = ready_for_io(1);
    return stream->rc != FX_OK;
}

static FxResult save_job(FxZ8PostLutJob *job, uint8_t state, FxResult error) {
    job->state = state;
    job->error = error;
    fx_z8_post_lut_job_seal(job);
    FxResult rc = store_journal();
    if (rc != FX_OK) return rc;
    if (state == FX_Z8_POST_LUT_DONE) COUNT(jobs_completed, 1);
    else if (state == FX_Z8_POST_LUT_COLLISION) COUNT(jobs_collision, 1);
    else if (state == FX_Z8_POST_LUT_FAILED) COUNT(jobs_failed, 1);
    return error;
}

static FxResult grade(FxZ8PostLutJob *job, const char *temp_path) {
    unsigned length = 0;
    while (length < SOURCE_PATH_BYTES && job->source_path[length]) ++length;
    if (!valid_source(job->source_path, job->volume, length)) return FX_INTEGRITY;
    FxResult rc = load_cube(job);
    PostStream stream = {.source = {-1}, .temp = {-1}};
    if (rc == FX_OK) rc = open_file(job->source_path, 0, &stream.source);
    if (rc == FX_OK) rc = mutate_absent(temp_path, NULL, &stream.temp);
    if (rc == FX_OK) {
        PostLutResult result;
        const PostLutIo io = {&stream, stream_read, stream_write, stream_patch, stream_cancel};
        fx_sha256_init(&stream.source_hash);
        int codec = post_lut_process(worker.codec_memory.base, post_lut_workspace_size(), &io,
                                     worker.cube, worker.cache, &result);
        if (stream.rc != FX_OK) rc = stream.rc;
        else if (codec != POST_LUT_OK || result.input_bytes != job->expected_source_length) rc = FX_INTEGRITY;
        uint8_t digest[32];
        fx_sha256_final(&stream.source_hash, digest);
        if (rc == FX_OK && memcmp(digest, job->source_sha256, sizeof(digest))) rc = FX_INTEGRITY;
    }
    rc = close_file(&stream.source, rc);
    rc = close_file(&stream.temp, rc);
    if (rc == FX_OK) rc = file_sha(temp_path, stream.bytes_out, job->output_sha256);
    if (rc == FX_OK) return save_job(job, FX_Z8_POST_LUT_TEMP_READY, FX_OK);
    return rc;
}

static FxResult process_job(FxZ8PostLutJob *job) {
    if (!job->output_id || !(job->flags & JOB_BOUND_LOOK))
        return save_job(job, FX_Z8_POST_LUT_FAILED, FX_INTEGRITY);
    char final_path[48], temp_path[48];
    output_paths(job, final_path, temp_path);
    FxZ8PostLutArtifact final = {0}, temp = {0};
    FxResult rc = file_sha(final_path, 0, final.sha256);
    if (rc != FX_OK && rc != FX_EMPTY) return rc;
    final.state = rc == FX_OK ? FX_Z8_POST_LUT_PRESENT : FX_Z8_POST_LUT_ABSENT;
    FxZ8PostLutReplayAction action = fx_z8_post_lut_replay(job, &final, NULL);
    if (action == FX_Z8_POST_LUT_REPLAY_CHECK_TEMP) {
        rc = file_sha(temp_path, 0, temp.sha256);
        if (rc != FX_OK && rc != FX_EMPTY) return rc;
        temp.state = rc == FX_OK ? FX_Z8_POST_LUT_PRESENT : FX_Z8_POST_LUT_ABSENT;
        action = fx_z8_post_lut_replay(job, &final, &temp);
    }
    switch (action) {
    case FX_Z8_POST_LUT_REPLAY_SAVE:
        return save_job(job, job->state, job->state == FX_Z8_POST_LUT_COLLISION ? FX_STATE : FX_OK);
    case FX_Z8_POST_LUT_REPLAY_PUBLISH:
        /* Reopen the final on the next slice, regardless of rename success. */
        rc = mutate_absent(final_path, temp_path, NULL);
        return rc == FX_STATE ? FX_OK : rc;
    case FX_Z8_POST_LUT_REPLAY_RESTART:
        if (temp.state == FX_Z8_POST_LUT_PRESENT) {
            /* An unknown temp may be somebody else's. Persist a fresh name
             * before writing to it. */
            if (++job->retry_count >= MAX_TEMP_ATTEMPTS) return save_job(job, FX_Z8_POST_LUT_FAILED, FX_BUDGET);
            memset(job->output_sha256, 0, 32);
            return save_job(job, FX_Z8_POST_LUT_PENDING, FX_OK);
        }
        rc = grade(job, temp_path);
        if (rc == FX_EMPTY || rc == FX_INTEGRITY) return save_job(job, FX_Z8_POST_LUT_FAILED, rc);
        return rc == FX_STATE ? FX_OK : rc;
    default:
        return FX_INTEGRITY;
    }
}

static int work_slice(void) {
    worker.epoch = fx_z8_lut_io_epoch(worker.gate);
    if (!worker.epoch) { free_workspace(); return 0; }
    if (!photo_card_quiet()) return 0;
    uint32_t mount = fx_z8_lut_io_mount(worker.gate);
    char drive = (char)mount;
    if ((drive != 'A' && drive != 'B') || mount == worker.quarantined_mount) {
        free_workspace();
        return 0;
    }
    if (worker.mount != mount) {
        worker.mount = mount;
        worker.drive = drive;
        worker.loaded = 0;
        worker.flat = 0;
        worker.acknowledge = 0;
        worker.next_try = 0;
    }
    if (worker.next_try > photo_flight_ms()) return 0;
    uint64_t start = photo_flight_ms();
    FxZ8PostLutJob raw;
    int has_intake = photo_post_lut_take(drive, 0, &raw);
    uint32_t pending = worker.loaded ? pending_count() : 0;
    REPORT(jobs_pending, photo_post_lut_depth() + pending);
    if (worker.loaded && !pending && !has_intake) { free_workspace(); return 0; }
    FxResult rc = ensure_bounce();
    if (rc == FX_OK && !worker.loaded) {
        rc = directory_mode();
        if (rc == FX_OK) rc = load_journal();
    } else if (rc == FX_OK && worker.acknowledge) {
        if (photo_post_lut_take(drive, worker.acknowledge, NULL)) worker.acknowledge = 0;
    } else if (rc == FX_OK && has_intake && pending < FX_Z8_POST_LUT_QUEUE_CAPACITY) {
        uint64_t sequence = raw.sequence;
        rc = raw.mount_epoch == mount >> 8 ? intake(&raw) : FX_STALE;
        if (rc == FX_OK || rc == FX_EMPTY || rc == FX_INTEGRITY || rc == FX_STALE) {
            if (rc != FX_OK) COUNT(jobs_failed, 1);
            if (!photo_post_lut_take(drive, sequence, NULL)) worker.acknowledge = sequence;
        }
    } else if (rc == FX_OK) {
        for (uint32_t i = 0; i < worker.cursor.count; ++i) {
            FxZ8PostLutJob *job = &worker.fifo.records[i];
            if (job->state >= FX_Z8_POST_LUT_DONE) continue;
            rc = job->volume == worker.drive ? process_job(job) : FX_STALE;
            break;
        }
    }
    REPORT(last_job_ms, (uint32_t)(photo_flight_ms() - start));
    REPORT(last_error, rc);
    pending = worker.loaded ? pending_count() : 0;
    REPORT(jobs_pending, photo_post_lut_depth() + pending);
    if (rc != FX_OK) worker.next_try = photo_flight_ms() + RETRY_MS;
    if (stopping() && rc == FX_INTERRUPTED && (has_intake || pending)) COUNT(jobs_cancelled_off, 1);
    if (rc != FX_OK || (!has_intake && !pending) || stopping()) free_workspace();
    return 1;
}

int photo_post_lut_worker_slice(void) {
    uint32_t state = POST_IDLE;
    if (!atomic_compare_exchange_strong_explicit(&run_state, &state, POST_ACTIVE,
                                                 memory_order_acquire, memory_order_relaxed)) return 0;
    int worked = work_slice();
    state = POST_ACTIVE;
    if (!atomic_compare_exchange_strong_explicit(&run_state, &state, POST_IDLE,
                                                 memory_order_release, memory_order_relaxed)) {
        free_workspace();
        atomic_store_explicit(&run_state, POST_STOPPED, memory_order_release);
    }
    return worked;
}

static void post_task(void *context) {
    (void)context;
    for (;;) {
        if (TASK_DELAY(photo_post_lut_worker_slice() ? 1u : 20u)) break;
    }
}

void photo_post_lut_start(FxZ8LutIoGate *gate) {
    uint32_t state = atomic_load_explicit(&run_state, memory_order_acquire);
    if (state != POST_STOPPED) return;
    worker.gate = gate;
    if (worker.task_id <= 0) {
        const PostTask cfg = {.entry = (uintptr_t)post_task, .priority = 40, .stack_bytes = sizeof(worker_stack),
                              .stack = (uintptr_t)worker_stack, .processor = 1, .affinity = 1};
        int32_t id = TASK_CREATE(&cfg);
        if (id <= 0) { REPORT(last_error, FX_BUSY); return; }
        if (TASK_RESUME(id)) {
            (void)TASK_DELETE(id);
            REPORT(last_error, FX_STATE);
            return;
        }
        worker.task_id = id;
    }
    atomic_store_explicit(&run_state, POST_IDLE, memory_order_release);
}

FxResult photo_post_lut_stop(void) {
    uint32_t state = atomic_load_explicit(&run_state, memory_order_acquire);
    for (;;) {
        if (state == POST_STOPPED) return FX_OK;
        if (state == POST_STOPPING) return FX_BUSY;
        if (atomic_compare_exchange_weak_explicit(&run_state, &state, POST_STOPPING,
                                                  memory_order_acq_rel, memory_order_acquire)) {
            if (state == POST_ACTIVE) return FX_BUSY;
            free_workspace();
            atomic_store_explicit(&run_state, POST_STOPPED, memory_order_release);
            return FX_OK;
        }
    }
}
