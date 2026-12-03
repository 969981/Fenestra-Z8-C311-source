/* SPDX-License-Identifier: GPL-3.0-only */
#include "post_lut_worker.h"

#define POST_EVENT UINT32_C(0x04180002)
#define POST_MAGIC UINT32_C(0x31414c50)
#define POST_DEPTH UINT64_C(0x3f)
#define POST_CLOSE_REF (UINT64_C(1) << 16)
#define POST_CLOSE_REFS (UINT64_C(0xffff) << 16)
#define POST_CLOSE_REVISION (UINT64_C(1) << 32)

typedef struct {
    uint32_t magic, version, bytes, capacity;
    _Atomic uint64_t total, added, duplicate, non_jpeg, closed, overflow, malformed, contention;
    FxZ8PostLutCursor cursor;
    uint64_t last_timestamp, last_length;
    uint32_t last_event, last_id, last_aux, last_date, last_related[3], last_mount_epoch;
    uint64_t last_generation;
    uint8_t last_slot, last_media, last_volume, last_selection;
    uint16_t last_folder, last_file;
    _Atomic uint64_t control, sample_seq, other_event;
    _Atomic uint64_t last_capture_ms;
    uint8_t reserved[64];
} PhotoPostLutMetrics;

_Static_assert(sizeof(PhotoPostLutMetrics) == 256, "Plan A telemetry size");
_Static_assert(offsetof(PhotoPostLutMetrics, cursor) == 80, "Plan A cursor telemetry");
_Static_assert(offsetof(PhotoPostLutMetrics, last_timestamp) == 96, "Plan A sample telemetry");
_Static_assert(offsetof(PhotoPostLutMetrics, control) == 160, "Plan A atomic publication word");
_Static_assert(sizeof(FxZ8PostLutFifo) == 8192, "Plan A FIFO size");

_Alignas(64) PhotoPostLutMetrics photo_post_lut_metrics __attribute__((section(".post_lut_metrics"))) = {
    .magic = POST_MAGIC, .version = 1, .bytes = sizeof(PhotoPostLutMetrics), .capacity = FX_Z8_POST_LUT_QUEUE_CAPACITY,
};
_Alignas(64) FxZ8PostLutFifo photo_post_lut_fifo __attribute__((section(".post_lut_fifo")));
static _Atomic(FxZ8LutIoGate *) post_gate;
static _Atomic(const _Atomic uint32_t *) post_permit;

void photo_post_lut_bind(FxZ8LutIoGate *gate, const _Atomic uint32_t *permit) {
    atomic_store_explicit(&post_permit, permit, memory_order_relaxed);
    atomic_store_explicit(&post_gate, gate, memory_order_release);
}

uint32_t photo_post_lut_depth(void) {
    return (uint32_t)(atomic_load_explicit(&photo_post_lut_metrics.control, memory_order_acquire) & POST_DEPTH);
}

uint32_t photo_post_lut_overflow(void) {
    return (uint32_t)atomic_load_explicit(&photo_post_lut_metrics.overflow, memory_order_relaxed);
}

uint64_t photo_post_lut_last_activity(void) {
    return atomic_load_explicit(&photo_post_lut_metrics.last_capture_ms, memory_order_relaxed);
}

static int fifo_lock(PhotoPostLutMetrics *metrics, uint64_t *seq) {
    *seq = atomic_load_explicit(&metrics->sample_seq, memory_order_relaxed);
    return !(*seq & 1u) && atomic_compare_exchange_weak_explicit(&metrics->sample_seq, seq, *seq + 1u,
                                                                memory_order_acquire, memory_order_relaxed);
}

int photo_post_lut_generations(uint64_t out[FX_Z8_POST_LUT_QUEUE_CAPACITY + 1u]) {
    PhotoPostLutMetrics *metrics = &photo_post_lut_metrics;
    uint64_t seq;
    if (!fifo_lock(metrics, &seq)) return -1;
    const _Atomic uint32_t *permit = atomic_load_explicit(&post_permit, memory_order_relaxed);
    out[0] = permit ? atomic_load_explicit(permit, memory_order_acquire) & ~1u : 0;
    uint32_t count = metrics->cursor.count;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t index = (metrics->cursor.head + i) % FX_Z8_POST_LUT_QUEUE_CAPACITY;
        out[i + 1u] = photo_post_lut_fifo.records[index].lut_generation;
    }
    atomic_store_explicit(&metrics->sample_seq, seq + 2u, memory_order_release);
    return (int)count + 1;
}

/* The consumer copies one eligible record under the same short publication
 * lock as the tap, then acknowledges it separately after journal readback. */
int photo_post_lut_take(char drive, uint64_t acknowledge, FxZ8PostLutJob *out) {
    PhotoPostLutMetrics *metrics = &photo_post_lut_metrics;
    uint64_t seq;
    if (!fifo_lock(metrics, &seq)) return 0;
    FxZ8PostLutCursor *cursor = &metrics->cursor;
    int found = 0;
    for (uint32_t i = 0; i < cursor->count && !found; ++i) {
        uint32_t index = (cursor->head + i) % FX_Z8_POST_LUT_QUEUE_CAPACITY;
        FxZ8PostLutJob *record = &photo_post_lut_fifo.records[index];
        if (record->volume != drive || (acknowledge && record->sequence != acknowledge)) continue;
        if (!acknowledge) {
            *out = *record;
        } else {
            while (index != cursor->head) {
                uint32_t previous = (index + FX_Z8_POST_LUT_QUEUE_CAPACITY - 1u) % FX_Z8_POST_LUT_QUEUE_CAPACITY;
                photo_post_lut_fifo.records[index] = photo_post_lut_fifo.records[previous];
                index = previous;
            }
            photo_post_lut_fifo.records[cursor->head] = (FxZ8PostLutJob){0};
            cursor->head = (cursor->head + 1u) % FX_Z8_POST_LUT_QUEUE_CAPACITY;
            --cursor->count;
            atomic_fetch_sub_explicit(&metrics->control, 1, memory_order_acq_rel);
        }
        found = 1;
    }
    atomic_store_explicit(&metrics->sample_seq, seq + 2, memory_order_release);
    return found;
}

/* Close and publish contend on the same atomic word. Keep active close
 * references until the original storage gate is closed; its deferred CANCEL
 * remains the only authority for reopening. Incrementing the close revision
 * also invalidates producers suspended across a complete OFF/CANCEL pair. */
void photo_post_lut_close(FxZ8LutIoGate *gate, int lifecycle) {
    int observed = gate == atomic_load_explicit(&post_gate, memory_order_acquire);
    if (observed)
        atomic_fetch_add_explicit(&photo_post_lut_metrics.control,
                                  POST_CLOSE_REVISION | POST_CLOSE_REF, memory_order_acq_rel);
    fx_z8_lut_io_close_raw(gate, lifecycle);
    if (observed)
        atomic_fetch_sub_explicit(&photo_post_lut_metrics.control, POST_CLOSE_REF, memory_order_acq_rel);
}

enum { POST_REVOKED, POST_PUBLISHED, POST_CONTENDED };

__attribute__((noinline)) static int photo_post_lut_admission_publish(
        PhotoPostLutMetrics *metrics, const FxZ8LutIoGate *gate, uint32_t io_epoch,
        uint32_t mount, uint64_t control, uint32_t depth) {
    if (fx_z8_lut_io_epoch(gate) != io_epoch || fx_z8_lut_io_mount(gate) != mount) return POST_REVOKED;
    uint64_t original = control;
    if (atomic_compare_exchange_weak_explicit(&metrics->control, &control,
            (control & ~POST_DEPTH) | depth, memory_order_acq_rel, memory_order_acquire)) return POST_PUBLISHED;
    return atomic_load_explicit(&metrics->control, memory_order_acquire) != original
           ? POST_REVOKED : POST_CONTENDED;
}

static void post_snapshot(PhotoPostLutMetrics *metrics, const FxZ8PostLutJob *job, uint8_t slot) {
    metrics->last_timestamp = job->timestamp_24mhz;
    metrics->last_length = job->expected_source_length;
    metrics->last_event = job->event_id;
    metrics->last_id = job->packed_file_id;
    metrics->last_aux = job->notification_aux;
    metrics->last_date = job->date_time;
    for (unsigned i = 0; i < 3; ++i) metrics->last_related[i] = job->related_slot[i];
    metrics->last_mount_epoch = job->mount_epoch;
    metrics->last_generation = job->lut_generation;
    metrics->last_slot = slot;
    metrics->last_media = job->media_kind;
    metrics->last_volume = (uint8_t)job->volume;
    metrics->last_selection = job->lut_selection;
    metrics->last_folder = (uint16_t)fx_z8_post_lut_dcf_folder(job->packed_file_id);
    metrics->last_file = (uint16_t)fx_z8_post_lut_dcf_file_number(job->packed_file_id);
}

void photo_post_lut_notify(uint32_t event, uintptr_t notification, uintptr_t writer) {
    PhotoPostLutMetrics *metrics = &photo_post_lut_metrics;
    atomic_fetch_add_explicit(&metrics->total, 1, memory_order_relaxed);
    if (event != POST_EVENT) {
        atomic_fetch_add_explicit(&metrics->other_event, 1, memory_order_relaxed);
        return;
    }
    if (!notification || (notification & 3u) || notification > UINTPTR_MAX - 0x1fu ||
        !writer || (writer & 7u) || writer > UINTPTR_MAX - 0x37u) {
        atomic_fetch_add_explicit(&metrics->malformed, 1, memory_order_relaxed);
        return;
    }

    uint64_t control = atomic_load_explicit(&metrics->control, memory_order_acquire);
    FxZ8LutIoGate *gate = atomic_load_explicit(&post_gate, memory_order_acquire);
    uint32_t io_epoch = gate ? fx_z8_lut_io_epoch(gate) : 0;
    uint32_t mount = gate ? fx_z8_lut_io_mount(gate) : 0;
    const _Atomic uint32_t *permit = atomic_load_explicit(&post_permit, memory_order_relaxed);
    uint32_t selection = permit ? atomic_load_explicit(permit, memory_order_acquire) : 0;
    const volatile uint32_t *words = (const volatile uint32_t *)notification;
    uint32_t packed = words[0];
    uint8_t slot = (uint8_t)fx_z8_post_lut_dcf_slot(packed);
    uint8_t kind = (uint8_t)fx_z8_post_lut_dcf_media_kind(packed);
    atomic_store_explicit(&metrics->last_capture_ms, photo_flight_ms(), memory_order_relaxed);
    if (kind) atomic_fetch_add_explicit(&metrics->non_jpeg, 1, memory_order_relaxed);
    int closed = !io_epoch || (control & POST_CLOSE_REFS);
    if (!kind && closed) atomic_fetch_add_explicit(&metrics->closed, 1, memory_order_relaxed);
    if (slot >= 2) atomic_fetch_add_explicit(&metrics->malformed, 1, memory_order_relaxed);

    uint64_t seq = atomic_load_explicit(&metrics->sample_seq, memory_order_relaxed);
    if ((seq & 1u) || !atomic_compare_exchange_weak_explicit(&metrics->sample_seq, &seq, seq + 1,
                                                            memory_order_acquire, memory_order_relaxed)) {
        atomic_fetch_add_explicit(&metrics->contention, 1, memory_order_relaxed);
        return;
    }

    FxZ8PostLutJob job = {0};
    job.expected_source_length = *(const volatile uint64_t *)(writer + 0x30u);
    job.event_id = event;
    job.packed_file_id = packed;
    job.notification_aux = words[1];
    job.date_time = words[3];
    job.related_slot[0] = words[5];
    job.related_slot[1] = words[6];
    job.related_slot[2] = words[7];
    job.volume = slot < 2 ? (char)('A' + slot) : 0;
    job.media_kind = kind;
    job.mount_epoch = mount >> 8;
    job.lut_selection = (uint8_t)(selection & 1u);
    job.lut_generation = job.lut_selection ? selection & ~1u : 0;
#if defined(FX_POST_LUT_TEST)
    job.timestamp_24mhz = photo_flight_ms() * 24000u;
#else
    __asm__ volatile("mrs %0, cntpct_el0" : "=r"(job.timestamp_24mhz) :: "memory");
#endif
    post_snapshot(metrics, &job, slot);

    if (!kind && !closed && slot < 2 && (selection & 1u)) {
        /* Reload after taking the producer slot to avoid admitting from a
         * stale depth. Retain the original revision to reject OFF/CANCEL ABA. */
        uint64_t now = atomic_load_explicit(&metrics->control, memory_order_acquire);
        if ((now & ~POST_DEPTH) != (control & ~POST_DEPTH) || fx_z8_lut_io_epoch(gate) != io_epoch) {
            atomic_fetch_add_explicit(&metrics->closed, 1, memory_order_relaxed);
        } else {
            FxZ8PostLutCursor draft = metrics->cursor;
            unsigned tail = (draft.head + draft.count) % FX_Z8_POST_LUT_QUEUE_CAPACITY;
            switch (fx_z8_post_lut_fifo_push(&photo_post_lut_fifo, &draft, &job)) {
            case FX_Z8_POST_LUT_ADDED: {
                int result = photo_post_lut_admission_publish(metrics, gate, io_epoch, mount, now, draft.count);
                if (result == POST_PUBLISHED) {
                    metrics->cursor = draft;
                    atomic_fetch_add_explicit(&metrics->added, 1, memory_order_relaxed);
                } else {
                    photo_post_lut_fifo.records[tail] = (FxZ8PostLutJob){0};
                    _Atomic uint64_t *counter = result == POST_REVOKED ? &metrics->closed : &metrics->contention;
                    atomic_fetch_add_explicit(counter, 1, memory_order_relaxed);
                }
                break;
            }
            case FX_Z8_POST_LUT_OVERFLOW:
                atomic_fetch_add_explicit(&metrics->overflow, 1, memory_order_relaxed);
                break;
            case FX_Z8_POST_LUT_DUPLICATE:
                atomic_fetch_add_explicit(&metrics->duplicate, 1, memory_order_relaxed);
                break;
            default:
                atomic_fetch_add_explicit(&metrics->malformed, 1, memory_order_relaxed);
                break;
            }
        }
    }
    atomic_store_explicit(&metrics->sample_seq, seq + 2, memory_order_release);
}
