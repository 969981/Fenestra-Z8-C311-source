/* SPDX-License-Identifier: GPL-3.0-only */
/* sp_af mask write handler, slot 0x409B0000 + 0x4A0.
 *
 * The frontend module reaches it through fx_sdk_call_frame with a binding of
 * ABI FX_CALL_AAPCS64, so the loader runs it through fx_native_aapcs64: x0 and
 * x1 receive frame.integer[0] and frame.integer[1], and x0 and x1 on return
 * become result[0] and result[1]. Arguments: x0 = new photo mask word,
 * x1 = new video mask word. Each word is filtered by its legal bit set
 * (photo 0x5FF, video 0x6F1), both filtered words are written straight to the
 * SP mask record at 0xA03D49D08 and 0xA03D49D0C, and the pair returns in
 * x0/x1. The 32-bit AND also clears the upper half of each register, so the
 * results are plain u32 values.
 *
 * The handler is position-independent: the record address is built with
 * movz/movk, there is no PC-relative word. It touches x0, x1, x9, x10 and x11
 * only, never uses the stack and keeps every callee-saved register. */
    .section .text.sp_af_write_handler, "ax", %progbits
    .balign 4
    .global sp_af_write_handler
    .type sp_af_write_handler, %function
sp_af_write_handler:
    movz    w9, #0x5ff                   /* photo bit set */
    movz    w10, #0x6f1                  /* video bit set */
    and     w0, w0, w9
    and     w1, w1, w10
    movz    x11, #0x9d08
    movk    x11, #0x3d4, lsl #16
    movk    x11, #0xa, lsl #32           /* x11 = 0xA03D49D08, the photo mask word */
    str     w0, [x11]
    str     w1, [x11, #4]                /* 0xA03D49D0C, the video mask word */
    ret
    .size sp_af_write_handler, . - sp_af_write_handler
