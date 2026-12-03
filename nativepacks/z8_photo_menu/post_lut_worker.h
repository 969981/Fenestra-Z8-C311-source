/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef FX_Z8_POST_LUT_WORKER_H
#define FX_Z8_POST_LUT_WORKER_H

#include "photo_menu.h"
#include "fenestra_z8_post_lut_queue.h"

#define PHOTO_POST_LUT_WORKER_TELEMETRY UINT64_C(0x40b87100)
#define PHOTO_POST_LUT_WORKER_MAGIC UINT32_C(0x33414c50)

typedef struct {
    uint32_t magic, version, bytes;
    _Atomic uint32_t jobs_enqueued, jobs_completed, jobs_pending, jobs_failed, jobs_collision;
    _Atomic uint32_t jobs_cancelled_off, jobs_replayed, last_job_ms, last_error;
    _Atomic uint32_t last_card_op, last_native_status, workspace_active_bytes;
    _Atomic uint64_t dma_bounce_addr;
} PhotoPostLutWorkerMetrics;

extern PhotoPostLutWorkerMetrics photo_post_lut_worker_metrics;
void photo_post_lut_start(FxZ8LutIoGate *);
FxResult photo_post_lut_stop(void);
FxResult photo_post_lut_select(char drive, const char *path, uint32_t token, const uint8_t digest[32]);
int photo_post_lut_worker_slice(void);
int photo_post_lut_take(char drive, uint64_t acknowledge, FxZ8PostLutJob *);
uint32_t photo_post_lut_depth(void);
uint32_t photo_post_lut_overflow(void);
uint64_t photo_post_lut_last_activity(void);
int photo_post_lut_generations(uint64_t out[FX_Z8_POST_LUT_QUEUE_CAPACITY + 1u]);

int photo_card_quiet(void);
void photo_card_activity(void);

#endif
