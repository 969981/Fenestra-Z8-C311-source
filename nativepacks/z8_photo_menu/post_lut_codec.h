/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef FENESTRA_POST_LUT_CODEC_H
#define FENESTRA_POST_LUT_CODEC_H

#include <stddef.h>
#include <stdint.h>

#include "../../modules/jpeg_lut/cube.h"

#define POST_LUT_WORKSPACE_ALIGN 8u

enum {
    POST_LUT_OK = 0,
    POST_LUT_ERR_ARGUMENT = -1,
    POST_LUT_ERR_WORKSPACE = -2,
    POST_LUT_ERR_INPUT = -3,
    POST_LUT_ERR_OUTPUT = -4,
    POST_LUT_ERR_UNSUPPORTED = -5,
    POST_LUT_ERR_MALFORMED = -6,
    POST_LUT_ERR_CANCELLED = -7,
};

enum { POST_LUT_OPT_GRADE_PREVIEWS = 1u };

typedef struct {
    void *ctx;
    /* Return bytes transferred (short transfers are allowed), or a negative
     * value on failure. A zero read is EOF. A zero write is a failure. */
    int32_t (*read)(void *ctx, uint8_t *buf, uint32_t len);
    int32_t (*write)(void *ctx, const uint8_t *buf, uint32_t len);
    /* In-place overwrite at absolute output offset; leave the sequential
     * write position unchanged. Required for MPF. Return zero on success. */
    int (*patch)(void *ctx, uint64_t offset, const uint8_t *buf, uint32_t len);
    /* May yield. Called before I/O and after each completed MCU row. Any
     * nonzero return cancels before processing the next row. The buffered
     * source callback may already have read ahead. */
    int (*check_cancel)(void *ctx);
} PostLutIo;

typedef struct {
    uint32_t width, height, h_samp, v_samp;
    uint32_t mcu_rows_done, mpf_images;
    /* Source bytes consumed from the buffer and bytes accepted by write(). */
    uint64_t input_bytes, output_bytes;
    uint64_t primary_input_bytes, primary_output_bytes;
    /* Completed MPF children and IFD1 thumbnails. Skipped thumbnails retain
     * the original bytes. Requantized thumbnails are included in graded. */
    uint32_t previews_graded, thumbnail_graded, thumbnail_skipped, thumbnail_requantized;
} PostLutResult;

/* Exact required byte count for this build, independent of image size. */
size_t post_lut_workspace_size(void);

/* Transform an sRGB baseline JPEG to a new sequential stream. Explicit EXIF
 * ColorSpace must be 1. ICC profiles up to 256 KiB are accepted when their
 * RGB/XYZ matrix primaries and transfer curves match sRGB. The workspace
 * must be POST_LUT_WORKSPACE_ALIGN aligned. The CUBE must be immutable and
 * finalized with jpeg_cube_finish(). An optional aligned cache of 1<<20
 * uint32_t words must be zeroed or warmed for this same CUBE. Cache and CUBE
 * storage are separate from the workspace. The caller owns all storage.
 * Use a disposable output: partial writes are possible on every failure.
 * Result is optional and reports progress, including on failure. Dimensions
 * and mcu_rows_done refer to the primary image. The default grades previews.
 * Use post_lut_process_ex with options=0 to copy their original JPEG bytes. */
int post_lut_process(void *workspace, size_t workspace_size,
                     const PostLutIo *io, const JpegCube *cube,
                     uint32_t *cache, PostLutResult *result);
int post_lut_process_ex(void *workspace, size_t workspace_size,
                        const PostLutIo *io, const JpegCube *cube,
                        uint32_t *cache, PostLutResult *result, uint32_t options);

#endif
