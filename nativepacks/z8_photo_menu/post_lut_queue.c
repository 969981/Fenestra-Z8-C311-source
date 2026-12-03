/* SPDX-License-Identifier: GPL-3.0-only */
#include "fenestra_z8_post_lut_queue.h"

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "The Plan A native ABI requires little-endian integers"
#endif

#define JOB_OFFSET(field, offset) _Static_assert(offsetof(FxZ8PostLutJob, field) == offset, #field)
JOB_OFFSET(sequence, 0);
JOB_OFFSET(capture_sequence, 8);
JOB_OFFSET(expected_source_length, 16);
JOB_OFFSET(lut_generation, 24);
JOB_OFFSET(timestamp_24mhz, 32);
JOB_OFFSET(output_id, 40);
JOB_OFFSET(packed_file_id, 48);
JOB_OFFSET(mount_epoch, 52);
JOB_OFFSET(event_id, 56);
JOB_OFFSET(notification_aux, 60);
JOB_OFFSET(date_time, 64);
JOB_OFFSET(related_slot, 68);
JOB_OFFSET(source_sha256, 80);
JOB_OFFSET(output_sha256, 112);
JOB_OFFSET(lut_sha256, 144);
JOB_OFFSET(source_path, 176);
JOB_OFFSET(error, 240);
JOB_OFFSET(flags, 244);
JOB_OFFSET(retry_count, 246);
JOB_OFFSET(volume, 248);
JOB_OFFSET(state, 249);
JOB_OFFSET(media_kind, 250);
JOB_OFFSET(lut_selection, 251);
JOB_OFFSET(crc32, 252);
#undef JOB_OFFSET

_Static_assert(sizeof(FxZ8PostLutJob) == FX_Z8_POST_LUT_JOB_BYTES, "job ABI");
_Static_assert(sizeof(FxZ8PostLutFifo) == FX_Z8_POST_LUT_BODY_BYTES, "FIFO ABI");
_Static_assert(FX_Z8_POST_LUT_HEADER_BYTES + sizeof(FxZ8PostLutFifo) == FX_Z8_POST_LUT_JOURNAL_BYTES,
               "journal ABI");
_Static_assert((FX_Z8_POST_LUT_QUEUE_CAPACITY & (FX_Z8_POST_LUT_QUEUE_CAPACITY - 1)) == 0,
               "FIFO capacity must be a power of two");

enum {
    JOURNAL_VERSION = 1,
    JOURNAL_VERSION_OFFSET = 8,
    JOURNAL_HEADER_BYTES_OFFSET = 10,
    JOURNAL_BYTES_OFFSET = 12,
    JOURNAL_GENERATION_OFFSET = 16,
    JOURNAL_NEXT_SEQUENCE_OFFSET = 24,
    JOURNAL_COUNT_OFFSET = 32,
    JOURNAL_BANK_OFFSET = 36,
    JOURNAL_RESERVED_OFFSET = 37,
    JOURNAL_BODY_CRC_OFFSET = 56,
    JOURNAL_HEADER_CRC_OFFSET = 60
};
static const uint8_t journal_magic[8] = {'F', 'X', 'P', 'L', 'J', 'N', 'L', 0};

static void copy_bytes(void *destination, const void *source, size_t bytes) {
    uint8_t *to = destination;
    const uint8_t *from = source;
    for (size_t i = 0; i < bytes; ++i) to[i] = from[i];
}

static void clear_bytes(void *destination, size_t bytes) {
    uint8_t *to = destination;
    for (size_t i = 0; i < bytes; ++i) to[i] = 0;
}

static int is_zero(const void *data, size_t bytes) {
    const uint8_t *p = data;
    for (size_t i = 0; i < bytes; ++i)
        if (p[i]) return 0;
    return 1;
}

static int bytes_equal(const uint8_t *a, const uint8_t *b, size_t bytes) {
    for (size_t i = 0; i < bytes; ++i)
        if (a[i] != b[i]) return 0;
    return 1;
}

uint32_t fx_z8_post_lut_crc32(const void *data, size_t size) {
    static const uint32_t nibble[16] = {
        0x00000000u, 0x1db71064u, 0x3b6e20c8u, 0x26d930acu,
        0x76dc4190u, 0x6b6b51f4u, 0x4db26158u, 0x5005713cu,
        0xedb88320u, 0xf00f9344u, 0xd6d6a3e8u, 0xcb61b38cu,
        0x9b64c2b0u, 0x86d3d2d4u, 0xa00ae278u, 0xbdbdf21cu
    };
    const uint8_t *p = data;
    uint32_t crc = UINT32_MAX;
    for (size_t i = 0; i < size; ++i) {
        crc ^= p[i];
        crc = (crc >> 4) ^ nibble[crc & 0xf];
        crc = (crc >> 4) ^ nibble[crc & 0xf];
    }
    return ~crc;
}

void fx_z8_post_lut_job_seal(FxZ8PostLutJob *job) {
    if (job->state == FX_Z8_POST_LUT_EMPTY) {
        clear_bytes(job, sizeof(*job));
    } else {
        job->crc32 = fx_z8_post_lut_crc32(job, offsetof(FxZ8PostLutJob, crc32));
    }
}

static int valid_volume(char volume) { return volume == 'A' || volume == 'B'; }

static int valid_file(const FxZ8PostLutJob *job) {
    return job->volume && job->volume == fx_z8_post_lut_dcf_volume(job->packed_file_id) &&
           job->media_kind <= FX_Z8_POST_LUT_TIF &&
           job->media_kind == fx_z8_post_lut_dcf_media_kind(job->packed_file_id);
}

int fx_z8_post_lut_job_verify(const FxZ8PostLutJob *job) {
    if (!job) return 0;
    if (job->state == FX_Z8_POST_LUT_EMPTY) return is_zero(job, sizeof(*job));
    return job->state <= FX_Z8_POST_LUT_FAILED && job->sequence && valid_file(job) &&
           job->crc32 == fx_z8_post_lut_crc32(job, offsetof(FxZ8PostLutJob, crc32));
}

int fx_z8_post_lut_output_path(char volume, uint64_t id, char out[FX_Z8_POST_LUT_OUTPUT_PATH_BYTES]) {
    static const char prefix[] = "X:\\FENESTRA\\GRADE\\";
    static const char digits[] = "0123456789ABCDEF";
    static const char extension[] = ".JPG";
    enum { PREFIX_BYTES = sizeof(prefix) - 1, ID_BYTES = 16 };
    _Static_assert(PREFIX_BYTES + ID_BYTES + sizeof(extension) == FX_Z8_POST_LUT_OUTPUT_PATH_BYTES,
                   "output path extent");
    if (!out || !id || !valid_volume(volume)) return 0;
    copy_bytes(out, prefix, PREFIX_BYTES);
    out[0] = volume;
    for (unsigned i = 0; i < ID_BYTES; ++i)
        out[PREFIX_BYTES + i] = digits[(id >> (4 * (ID_BYTES - 1 - i))) & 0xf];
    copy_bytes(out + PREFIX_BYTES + ID_BYTES, extension, sizeof(extension));
    return 1;
}

static int valid_cursor(const FxZ8PostLutCursor *cursor) {
    return cursor && cursor->head < FX_Z8_POST_LUT_QUEUE_CAPACITY &&
           cursor->count <= FX_Z8_POST_LUT_QUEUE_CAPACITY &&
           (cursor->next_sequence || !cursor->count);
}

static uint32_t index_at(const FxZ8PostLutCursor *cursor, uint32_t offset) {
    return (cursor->head + offset) & (FX_Z8_POST_LUT_QUEUE_CAPACITY - 1);
}

FxZ8PostLutPushResult fx_z8_post_lut_fifo_push(FxZ8PostLutFifo *fifo, FxZ8PostLutCursor *cursor,
                                            const FxZ8PostLutJob *job) {
    if (!fifo || !job || !valid_cursor(cursor) || !valid_file(job))
        return FX_Z8_POST_LUT_INVALID;
    for (uint32_t i = 0; i < cursor->count; ++i) {
        const FxZ8PostLutJob *other = &fifo->records[index_at(cursor, i)];
        if (other->packed_file_id == job->packed_file_id && other->volume == job->volume &&
            other->mount_epoch == job->mount_epoch && other->date_time == job->date_time &&
            other->expected_source_length == job->expected_source_length)
            return FX_Z8_POST_LUT_DUPLICATE;
    }
    if (cursor->count == FX_Z8_POST_LUT_QUEUE_CAPACITY) return FX_Z8_POST_LUT_OVERFLOW;
    if (cursor->next_sequence == UINT64_MAX) return FX_Z8_POST_LUT_INVALID;
    FxZ8PostLutJob *record = &fifo->records[index_at(cursor, cursor->count)];
    copy_bytes(record, job, sizeof(*record));
    record->sequence = cursor->next_sequence ? cursor->next_sequence : 1;
    record->state = FX_Z8_POST_LUT_PENDING;
    fx_z8_post_lut_job_seal(record);
    cursor->next_sequence = record->sequence + 1;
    ++cursor->count;
    return FX_Z8_POST_LUT_ADDED;
}

int fx_z8_post_lut_fifo_pop(FxZ8PostLutFifo *fifo, FxZ8PostLutCursor *cursor, FxZ8PostLutJob *out) {
    if (!fifo || !out || !valid_cursor(cursor) || !cursor->count) return 0;
    FxZ8PostLutJob *record = &fifo->records[cursor->head];
    if (!fx_z8_post_lut_job_verify(record) || !record->sequence || record->sequence >= cursor->next_sequence)
        return 0;
    copy_bytes(out, record, sizeof(*record));
    clear_bytes(record, sizeof(*record));
    cursor->head = index_at(cursor, 1);
    --cursor->count;
    return 1;
}

static uint64_t read_le(const uint8_t *data, size_t bytes) {
    uint64_t value = 0;
    for (size_t i = 0; i < bytes; ++i) value |= (uint64_t)data[i] << (8 * i);
    return value;
}

static void write_le(uint8_t *data, size_t bytes, uint64_t value) {
    for (size_t i = 0; i < bytes; ++i) data[i] = (uint8_t)(value >> (8 * i));
}

static int valid_bank(uint64_t generation, uint32_t bank) {
    return generation && bank == ((generation - 1) & 1u);
}

int fx_z8_post_lut_journal_next(const FxZ8PostLutJournalInfo *current, FxZ8PostLutJournalInfo *out) {
    if (!out) return 0;
    uint64_t generation = 1;
    if (current) {
        if (!valid_bank(current->generation, current->bank) || current->generation == UINT64_MAX)
            return 0;
        generation = current->generation + 1;
    }
    out->generation = generation;
    out->next_sequence = 0;
    out->count = 0;
    out->bank = (uint32_t)((generation - 1) & 1u);
    return 1;
}

int fx_z8_post_lut_journal_encode(const FxZ8PostLutFifo *fifo, const FxZ8PostLutCursor *cursor,
                                 const FxZ8PostLutJournalInfo *destination, uint8_t *wire, size_t bytes) {
    if (!wire || bytes != FX_Z8_POST_LUT_JOURNAL_BYTES || !fifo || !valid_cursor(cursor) ||
        !destination || !valid_bank(destination->generation, destination->bank))
        return 0;
    uint64_t previous = 0;
    for (uint32_t i = 0; i < cursor->count; ++i) {
        const FxZ8PostLutJob *job = &fifo->records[index_at(cursor, i)];
        if (!fx_z8_post_lut_job_verify(job) || job->sequence <= previous || job->sequence >= cursor->next_sequence)
            return 0;
        previous = job->sequence;
    }
    clear_bytes(wire, bytes);
    copy_bytes(wire, journal_magic, sizeof(journal_magic));
    write_le(wire + JOURNAL_VERSION_OFFSET, 2, JOURNAL_VERSION);
    write_le(wire + JOURNAL_HEADER_BYTES_OFFSET, 2, FX_Z8_POST_LUT_HEADER_BYTES);
    write_le(wire + JOURNAL_BYTES_OFFSET, 4, FX_Z8_POST_LUT_JOURNAL_BYTES);
    write_le(wire + JOURNAL_GENERATION_OFFSET, 8, destination->generation);
    write_le(wire + JOURNAL_NEXT_SEQUENCE_OFFSET, 8, cursor->next_sequence ? cursor->next_sequence : 1);
    write_le(wire + JOURNAL_COUNT_OFFSET, 4, cursor->count);
    wire[JOURNAL_BANK_OFFSET] = (uint8_t)destination->bank;
    const size_t record_bytes = sizeof(FxZ8PostLutJob);
    uint8_t *body = wire + FX_Z8_POST_LUT_HEADER_BYTES;
    for (uint32_t i = 0; i < cursor->count; ++i)
        copy_bytes(body + i * record_bytes, &fifo->records[index_at(cursor, i)], record_bytes);
    write_le(wire + JOURNAL_BODY_CRC_OFFSET, 4, fx_z8_post_lut_crc32(body, FX_Z8_POST_LUT_BODY_BYTES));
    write_le(wire + JOURNAL_HEADER_CRC_OFFSET, 4, fx_z8_post_lut_crc32(wire, JOURNAL_HEADER_CRC_OFFSET));
    return 1;
}

int fx_z8_post_lut_journal_verify(const uint8_t *wire, size_t bytes, uint32_t bank,
                                 FxZ8PostLutJournalInfo *out) {
    if (!wire || bytes != FX_Z8_POST_LUT_JOURNAL_BYTES ||
        !bytes_equal(wire, journal_magic, sizeof(journal_magic)) ||
        read_le(wire + JOURNAL_VERSION_OFFSET, 2) != JOURNAL_VERSION ||
        read_le(wire + JOURNAL_HEADER_BYTES_OFFSET, 2) != FX_Z8_POST_LUT_HEADER_BYTES ||
        read_le(wire + JOURNAL_BYTES_OFFSET, 4) != FX_Z8_POST_LUT_JOURNAL_BYTES ||
        wire[JOURNAL_BANK_OFFSET] != bank ||
        !is_zero(wire + JOURNAL_RESERVED_OFFSET, JOURNAL_BODY_CRC_OFFSET - JOURNAL_RESERVED_OFFSET) ||
        read_le(wire + JOURNAL_HEADER_CRC_OFFSET, 4) != fx_z8_post_lut_crc32(wire, JOURNAL_HEADER_CRC_OFFSET))
        return 0;

    const uint8_t *body = wire + FX_Z8_POST_LUT_HEADER_BYTES;
    uint64_t generation = read_le(wire + JOURNAL_GENERATION_OFFSET, 8);
    uint64_t next_sequence = read_le(wire + JOURNAL_NEXT_SEQUENCE_OFFSET, 8);
    uint32_t count = (uint32_t)read_le(wire + JOURNAL_COUNT_OFFSET, 4);
    if (!valid_bank(generation, bank) || !next_sequence || count > FX_Z8_POST_LUT_QUEUE_CAPACITY ||
        read_le(wire + JOURNAL_BODY_CRC_OFFSET, 4) != fx_z8_post_lut_crc32(body, FX_Z8_POST_LUT_BODY_BYTES))
        return 0;

    const size_t record_bytes = sizeof(FxZ8PostLutJob);
    uint64_t previous = 0;
    for (uint32_t i = 0; i < count; ++i) {
        FxZ8PostLutJob job;
        copy_bytes(&job, body + i * record_bytes, record_bytes);
        if (!fx_z8_post_lut_job_verify(&job) || job.sequence <= previous || job.sequence >= next_sequence)
            return 0;
        previous = job.sequence;
    }
    if (!is_zero(body + count * record_bytes, FX_Z8_POST_LUT_BODY_BYTES - count * record_bytes))
        return 0;

    if (out) {
        out->generation = generation;
        out->next_sequence = next_sequence;
        out->count = count;
        out->bank = bank;
    }
    return 1;
}

int fx_z8_post_lut_journal_decode(const uint8_t *wire, size_t bytes, uint32_t bank,
                                 FxZ8PostLutFifo *fifo, FxZ8PostLutCursor *cursor,
                                 FxZ8PostLutJournalInfo *out) {
    FxZ8PostLutJournalInfo info;
    if (!fifo || !cursor || !fx_z8_post_lut_journal_verify(wire, bytes, bank, &info)) return 0;
    copy_bytes(fifo, wire + FX_Z8_POST_LUT_HEADER_BYTES, sizeof(*fifo));
    cursor->head = 0;
    cursor->count = info.count;
    cursor->next_sequence = info.next_sequence;
    if (out) *out = info;
    return 1;
}

int fx_z8_post_lut_journal_select(const uint8_t *bank0, size_t bytes0, const uint8_t *bank1, size_t bytes1,
                                 FxZ8PostLutJournalInfo *out) {
    if (!out) return 0;
    FxZ8PostLutJournalInfo first, second;
    int valid0 = fx_z8_post_lut_journal_verify(bank0, bytes0, 0, &first);
    int valid1 = fx_z8_post_lut_journal_verify(bank1, bytes1, 1, &second);
    if (!valid0 && !valid1) return 0;
    *out = valid1 && (!valid0 || second.generation > first.generation) ? second : first;
    return 1;
}

static int matching_output(const FxZ8PostLutJob *job, const FxZ8PostLutArtifact *artifact) {
    return artifact->state == FX_Z8_POST_LUT_PRESENT && job->output_id &&
           !is_zero(job->output_sha256, sizeof(job->output_sha256)) &&
           bytes_equal(job->output_sha256, artifact->sha256, sizeof(job->output_sha256));
}

static FxZ8PostLutReplayAction save_state(FxZ8PostLutJob *job, uint8_t state) {
    job->state = state;
    fx_z8_post_lut_job_seal(job);
    return FX_Z8_POST_LUT_REPLAY_SAVE;
}

FxZ8PostLutReplayAction fx_z8_post_lut_replay(FxZ8PostLutJob *job,
                                            const FxZ8PostLutArtifact *final,
                                            const FxZ8PostLutArtifact *temp) {
    if (!fx_z8_post_lut_job_verify(job)) return FX_Z8_POST_LUT_REPLAY_INVALID;
    if (job->state == FX_Z8_POST_LUT_EMPTY || job->state >= FX_Z8_POST_LUT_DONE)
        return FX_Z8_POST_LUT_REPLAY_IDLE;
    if (!final || final->state == FX_Z8_POST_LUT_UNCHECKED) return FX_Z8_POST_LUT_REPLAY_CHECK_FINAL;
    if (final->state == FX_Z8_POST_LUT_PRESENT)
        return save_state(job, matching_output(job, final) ? FX_Z8_POST_LUT_DONE : FX_Z8_POST_LUT_COLLISION);
    if (final->state == FX_Z8_POST_LUT_UNREADABLE) return FX_Z8_POST_LUT_REPLAY_RETRY;
    if (final->state != FX_Z8_POST_LUT_ABSENT) return FX_Z8_POST_LUT_REPLAY_INVALID;

    if (!temp || temp->state == FX_Z8_POST_LUT_UNCHECKED) return FX_Z8_POST_LUT_REPLAY_CHECK_TEMP;
    if (temp->state == FX_Z8_POST_LUT_UNREADABLE) return FX_Z8_POST_LUT_REPLAY_RETRY;
    if (temp->state != FX_Z8_POST_LUT_ABSENT && temp->state != FX_Z8_POST_LUT_PRESENT)
        return FX_Z8_POST_LUT_REPLAY_INVALID;
    if (matching_output(job, temp))
        return job->state == FX_Z8_POST_LUT_TEMP_READY ? FX_Z8_POST_LUT_REPLAY_PUBLISH :
                                                       save_state(job, FX_Z8_POST_LUT_TEMP_READY);
    return job->state == FX_Z8_POST_LUT_PENDING ? FX_Z8_POST_LUT_REPLAY_RESTART :
                                                save_state(job, FX_Z8_POST_LUT_PENDING);
}
