/* SPDX-License-Identifier: GPL-3.0-only */
/* sp_af native component entry, slot 0x409B0000 + 0x3E0 (FxNativePackEntry ABI).
 *
 * The capsule loader calls it as FxResult entry(const FxNativePackHost *host,
 * FxNativePackExports *out) once every IMAGE record is sealed, so x0 = host and
 * x1 = out and w0 must return FX_OK (0). The routine does two things.
 *
 * 1. Seed the SP mask record once. The record lives at 0xA03D49D04: marker,
 *    photo mask, video mask. When the marker is absent the photo mask 0x5F0 and
 *    the video mask 0x6F0 are written first and the marker 0x3146415A last, so
 *    the marker is the commit point (Ruling U-4): an interruption leaves at most
 *    a missing marker, never a marker over unwritten masks, and the next load
 *    seeds again. When the marker is present nothing is touched, so a user who
 *    turned every mode off keeps that state.
 * 2. Publish an empty export table: no providers, no symbols, one context word
 *    and the two registry callbacks the loader validates before publication.
 *    Both callbacks and the context word live in this unit, inside the EXEC
 *    image, which is what the loader's code/data checks require.
 *
 * The unit touches x0..x1 (arguments and result), x9..x12 and w0 only. It never
 * uses the stack and keeps every callee-saved register, so it is a plain leaf
 * under AAPCS64. The three ADR instructions are the only PC-relative words; the
 * unit is linked at its final address by sp_af.ld. */
    .section .text.sp_af_init, "ax", %progbits
    .balign 4
    .global sp_af_init
    .type sp_af_init, %function
sp_af_init:
    cbz     x0, .Largument
    cbz     x1, .Largument
    ldr     w9, [x0]                     /* host->abi */
    ldr     w11, [x0, #4]                /* host->bytes */
    mov     w10, #40                     /* sizeof(FxNativePackHost) */
    cmp     w9, #1                       /* FX_NATIVE_PACK_ABI */
    ccmp    w11, w10, #0, eq             /* abi == 1: flags = compare(bytes, 40); else all flags clear */
    b.lo    .Largument                   /* wrong abi (C = 0), or bytes < 40: FX_ARGUMENT */
    movz    x9, #0x9d04
    movk    x9, #0x3d4, lsl #16
    movk    x9, #0xa, lsl #32            /* x9 = 0xA03D49D04, the mask record */
    ldr     w10, [x9]                    /* marker */
    movz    w11, #0x415a
    movk    w11, #0x3146, lsl #16        /* w11 = 0x3146415A */
    cmp     w10, w11
    b.eq    .Lseeded
    movz    w12, #0x5f0
    str     w12, [x9, #4]                /* photo mask default */
    movz    w12, #0x6f0
    str     w12, [x9, #8]                /* video mask default */
    str     w11, [x9]                    /* marker last: the commit point; w11 still holds 0x3146415A */
.Lseeded:
    mov     w9, #56                      /* sizeof(FxNativePackExports) */
    mov     w10, #1                      /* FX_NATIVE_PACK_ABI */
    stp     w10, w9, [x1]                /* abi, bytes */
    stp     wzr, wzr, [x1, #8]           /* provider_count, symbol_count */
    stp     xzr, xzr, [x1, #16]          /* providers, symbols */
    adr     x10, .Lpending
    adr     x11, .Levent
    adr     x12, .Lcontext
    stp     x11, x10, [x1, #40]          /* event, pending */
    str     x12, [x1, #32]               /* context */
    mov     w0, #0                       /* FX_OK */
    ret
.Largument:
    mov     w0, #1                       /* FX_ARGUMENT */
    ret
    .size sp_af_init, . - sp_af_init

    /* FxResult event(void *context, uint32_t event): acknowledge the six
     * registry events (GUI_POLL, STOP, FAULT, RESUME, ABORT, PUBLISH), refuse
     * anything else with FX_ARGUMENT. x0 and w1 only. */
    .balign 4
    .type .Levent, %function
.Levent:
    sub     w9, w1, #1
    cmp     w9, #5                       /* 1 <= event <= 6 */
    mov     w0, #1                       /* FX_ARGUMENT */
    mov     w9, #0                       /* FX_OK */
    csel    w0, w9, w0, ls
    ret

    /* uint32_t pending(void *context): nothing is ever pending. */
    .balign 4
    .type .Lpending, %function
.Lpending:
    mov     w0, #0
    ret

    /* The exports context: one readable zero word inside the EXEC image. */
    .balign 4
.Lcontext:
    .word   0
