/* SPDX-License-Identifier: GPL-3.0-only */
/* sp_af native component: fixed placement inside slot 0x409B0000.
 *
 * The component entry (init routine) is the capsule entry at slot + 0x3E0. The
 * write handler is pinned to slot + 0x4A0, a constant the frontend binds to,
 * so the entry may grow up to 0xC0 bytes without moving the handler. Both must
 * stay below slot + 0x500, where the Z9 slice starts. The location counter
 * only moves forward, so a unit that outgrows its room fails the link. */
ENTRY(sp_af_init)
SECTIONS
{
    . = 0x409B03E0;
    .text.sp_af_init : { *(.text.sp_af_init) }
    . = 0x409B04A0;
    .text.sp_af_write_handler : { *(.text.sp_af_write_handler) }
    /DISCARD/ : { *(.comment) *(.note.GNU-stack) *(.eh_frame) }
}
