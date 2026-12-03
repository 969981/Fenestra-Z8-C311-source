/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef FENESTRA_Z8_POST_LUT_QUEUE_H
#define FENESTRA_Z8_POST_LUT_QUEUE_H

#include <stddef.h>
#include <stdint.h>

enum {
    FX_Z8_POST_LUT_QUEUE_CAPACITY = 32,
    FX_Z8_POST_LUT_JOB_BYTES = 256,
    FX_Z8_POST_LUT_BODY_BYTES = 8192,
    FX_Z8_POST_LUT_HEADER_BYTES = 64,
    FX_Z8_POST_LUT_JOURNAL_BYTES = 8256,
    FX_Z8_POST_LUT_OUTPUT_PATH_BYTES = 39
};

enum {
    FX_Z8_POST_LUT_EMPTY,
    FX_Z8_POST_LUT_PENDING,
    FX_Z8_POST_LUT_TEMP_READY,
    FX_Z8_POST_LUT_DONE,
    FX_Z8_POST_LUT_COLLISION,
    FX_Z8_POST_LUT_FAILED
};

enum {
    FX_Z8_POST_LUT_JPG,
    FX_Z8_POST_LUT_HIF,
    FX_Z8_POST_LUT_NEF,
    FX_Z8_POST_LUT_TIF
};

/* Native and journal record ABI. All integer fields are little endian on wire.
 * A zero capture sequence, output ID or SHA-256 represents unknown evidence.
 * A zero source path indicates that the worker still needs to resolve the DCF ID.
 * The CRC is IEEE CRC-32 over bytes 0..251. EMPTY is an all-zero record. */
typedef struct {
    uint64_t sequence;
    uint64_t capture_sequence;
    uint64_t expected_source_length;
    uint64_t lut_generation;
    uint64_t timestamp_24mhz;
    uint64_t output_id;
    uint32_t packed_file_id;
    uint32_t mount_epoch;
    uint32_t event_id;
    uint32_t notification_aux;
    uint32_t date_time;
    uint32_t related_slot[3];
    uint8_t source_sha256[32];
    uint8_t output_sha256[32];
    uint8_t lut_sha256[32];
    char source_path[64];
    int32_t error;
    uint16_t flags;
    uint16_t retry_count;
    char volume;
    uint8_t state;
    uint8_t media_kind;
    uint8_t lut_selection;
    uint32_t crc32;
} FxZ8PostLutJob;

typedef struct {
    FxZ8PostLutJob records[FX_Z8_POST_LUT_QUEUE_CAPACITY];
} FxZ8PostLutFifo;

typedef struct {
    uint32_t head;
    uint32_t count;
    uint64_t next_sequence;
} FxZ8PostLutCursor;

typedef enum {
    FX_Z8_POST_LUT_ADDED,
    FX_Z8_POST_LUT_OVERFLOW,
    FX_Z8_POST_LUT_DUPLICATE,
    FX_Z8_POST_LUT_INVALID
} FxZ8PostLutPushResult;

static inline uint32_t fx_z8_post_lut_dcf_slot(uint32_t id) { return (id >> 29) & 3u; }
static inline uint32_t fx_z8_post_lut_dcf_folder(uint32_t id) { return (id >> 19) & 0x3ffu; }
static inline uint32_t fx_z8_post_lut_dcf_file_number(uint32_t id) { return (id >> 5) & 0x3fffu; }
static inline uint32_t fx_z8_post_lut_dcf_media_kind(uint32_t id) { return id & 0xfu; }
static inline char fx_z8_post_lut_dcf_volume(uint32_t id) {
    uint32_t slot = fx_z8_post_lut_dcf_slot(id);
    return slot < 2 ? (char)('A' + slot) : 0;
}

uint32_t fx_z8_post_lut_crc32(const void *data, size_t size);
void fx_z8_post_lut_job_seal(FxZ8PostLutJob *job);
int fx_z8_post_lut_job_verify(const FxZ8PostLutJob *job);
int fx_z8_post_lut_output_path(char volume, uint64_t id, char out[FX_Z8_POST_LUT_OUTPUT_PATH_BYTES]);

/* Callers serialize cursor/record access. A zero-initialized FIFO and cursor
 * are empty and the first successful push takes sequence 1. A full queue
 * retains all entries. An active duplicate takes precedence over overflow. */
FxZ8PostLutPushResult fx_z8_post_lut_fifo_push(FxZ8PostLutFifo *fifo, FxZ8PostLutCursor *cursor,
                                            const FxZ8PostLutJob *job);
int fx_z8_post_lut_fifo_pop(FxZ8PostLutFifo *fifo, FxZ8PostLutCursor *cursor, FxZ8PostLutJob *out);

typedef struct {
    uint64_t generation;
    uint64_t next_sequence;
    uint32_t count;
    uint32_t bank;
} FxZ8PostLutJournalInfo;

/* Banks are numbered 0 and 1. NULL current starts at bank 0, generation 1.
 * Request the successor of the last verified bank, and publish that successor
 * as current only after the outside storage layer has durably written it. */
int fx_z8_post_lut_journal_next(const FxZ8PostLutJournalInfo *current, FxZ8PostLutJournalInfo *out);
int fx_z8_post_lut_journal_encode(const FxZ8PostLutFifo *fifo, const FxZ8PostLutCursor *cursor,
                                 const FxZ8PostLutJournalInfo *destination, uint8_t *wire, size_t bytes);
int fx_z8_post_lut_journal_verify(const uint8_t *wire, size_t bytes, uint32_t bank,
                                 FxZ8PostLutJournalInfo *out);
int fx_z8_post_lut_journal_decode(const uint8_t *wire, size_t bytes, uint32_t bank,
                                 FxZ8PostLutFifo *fifo, FxZ8PostLutCursor *cursor,
                                 FxZ8PostLutJournalInfo *out);
int fx_z8_post_lut_journal_select(const uint8_t *bank0, size_t bytes0, const uint8_t *bank1, size_t bytes1,
                                 FxZ8PostLutJournalInfo *out);

typedef enum {
    FX_Z8_POST_LUT_UNCHECKED,
    FX_Z8_POST_LUT_ABSENT,
    FX_Z8_POST_LUT_PRESENT,
    FX_Z8_POST_LUT_UNREADABLE
} FxZ8PostLutArtifactState;

typedef struct {
    FxZ8PostLutArtifactState state;
    uint8_t sha256[32];
} FxZ8PostLutArtifact;

typedef enum {
    FX_Z8_POST_LUT_REPLAY_INVALID,
    FX_Z8_POST_LUT_REPLAY_IDLE,
    FX_Z8_POST_LUT_REPLAY_CHECK_FINAL,
    FX_Z8_POST_LUT_REPLAY_CHECK_TEMP,
    FX_Z8_POST_LUT_REPLAY_RETRY,
    FX_Z8_POST_LUT_REPLAY_SAVE,
    FX_Z8_POST_LUT_REPLAY_PUBLISH,
    FX_Z8_POST_LUT_REPLAY_RESTART
} FxZ8PostLutReplayAction;

/* Replay changes job only on SAVE, resealing it for persistence. A caller must
 * persist SAVE before asking for further actions. PUBLISH requires a verified
 * temp and a missing final. After publish, observe final again for confirmation.
 * RESTART covers missing or mismatched temp. If a mismatched temp is present,
 * the worker must preserve it and choose a fresh temp unless it proves ownership.
 * PUBLISH must be a no-replace operation against a destination that may appear
 * after observation. An unreadable artifact yields RETRY. */
FxZ8PostLutReplayAction fx_z8_post_lut_replay(FxZ8PostLutJob *job,
                                            const FxZ8PostLutArtifact *final,
                                            const FxZ8PostLutArtifact *temp);

#endif
