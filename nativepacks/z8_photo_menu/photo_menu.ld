/* SPDX-License-Identifier: GPL-3.0-only */
ENTRY(fx_native_pack_entry)
PHDRS {
  code PT_LOAD FLAGS(5);
  resources PT_LOAD FLAGS(4);
  state PT_LOAD FLAGS(6);
  stack PT_LOAD FLAGS(6);
  post_lut PT_LOAD FLAGS(6);
  post_worker_code PT_LOAD FLAGS(5);
  post_worker_ro PT_LOAD FLAGS(4);
  post_worker_rw PT_LOAD FLAGS(6);
}
SECTIONS {
  . = 0x409db000;
  .post_worker_text : ALIGN(16) {
    *post_lut_worker.o(.text*)
    *post_lut_card.o(.text*)
    *post_lut_codec.o(.text*)
    *cube.o(.text*)
    *sha256.o(.text*)
  } :post_worker_code
  ASSERT(. <= 0x409e3000, "Plan A worker RX exceeded")
  . = 0x409e3000;
  .post_worker_ro : ALIGN(16) {
    *post_lut_queue.o(.rodata*)
    *post_lut_worker.o(.rodata*)
    *post_lut_card.o(.rodata*)
    *post_lut_codec.o(.rodata*)
    *cube.o(.rodata*)
    *sha256.o(.rodata*)
  } :post_worker_ro
  ASSERT(. <= 0x409e4000, "Plan A worker RO exceeded")
  . = 0x409e4000;
  .post_worker_rw (NOLOAD) : ALIGN(64) {
    *(.post_worker_bss)
    KEEP(*(.post_worker_stack))
  } :post_worker_rw
  ASSERT(. <= 0x409ec000, "Plan A worker RW exceeded")
  . = 0x40b60000;
  .text : ALIGN(16) {
    KEEP(*(.photo_prefix))
    *(.text*)
  } :code
  /* Keep menu label data out of the fixed descriptor and event-table region. */
  .menu_literals : ALIGN(8) { *photo_ui.o(.rodata*) } :code
  ASSERT(. <= 0x40b6c000, "photo menu RX exceeded")
  . = 0x40b6c000;
  .photo_layout : { KEEP(*(.photo_layout)) } :resources
  .rodata : ALIGN(8) { *(.rodata*) } :resources
  ASSERT(. <= 0x40b70000, "photo menu RO exceeded")
  . = 0x40b70000;
  .data : ALIGN(16) { *(.data*) } :state
  .bss (NOLOAD) : ALIGN(16) { *(.bss*) *(COMMON) } :state
  ASSERT(. <= 0x40b73000, "photo menu state overlaps the flight recorder")
  . = 0x40b73000;
  .flight (NOLOAD) : ALIGN(64) {
    KEEP(*(.flight.records))
    KEEP(*(.flight.head))
    KEEP(*(.flight.heartbeats))
    KEEP(*(.flight.watchdog))
  } :state
  ASSERT(photo_flight_ring == 0x40b73000 && photo_flight_head == 0x40b73800,
         "photo menu flight recorder ABI moved")
  ASSERT(photo_heartbeat_slots == 0x40b73808 && photo_watchdog_status == 0x40b73908 &&
         . == 0x40b73928, "photo menu heartbeat or watchdog ABI moved")
  .browser (NOLOAD) : ALIGN(16) { KEEP(*(.browser)) } :state
  ASSERT(. <= 0x40b78000, "photo menu RW exceeded")
  . = 0x40b78000;
  .stack (NOLOAD) : ALIGN(16) { KEEP(*(.stack)) } :stack
  ASSERT(. == 0x40b80000, "photo menu worker stack extent")
  . = 0x40b85000;
  .post_lut_metrics : ALIGN(64) { KEEP(*(.post_lut_metrics)) } :post_lut
  .post_lut_fifo (NOLOAD) : ALIGN(64) { KEEP(*(.post_lut_fifo)) } :post_lut
  ASSERT(!DEFINED(photo_post_lut_tap) ||
         (photo_post_lut_metrics == 0x40b85000 && photo_post_lut_fifo == 0x40b85100 && . == 0x40b87100),
         "Plan A post-save RAM ABI moved")
  .post_worker_metrics : ALIGN(64) { KEEP(*(.post_worker_metrics)) } :post_lut
  ASSERT(!DEFINED(photo_post_lut_worker_slice) ||
         (photo_post_lut_worker_metrics == 0x40b87100 && . == 0x40b87148), "Plan A worker telemetry ABI moved")
  /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) *(.ARM.exidx*) }
  PROVIDE(photo_stock_text = 0x4032e130);
  PROVIDE(photo_power_off_continue = 0x40d6733c);
  PROVIDE(photo_power_cancel_continue = 0x40d67330);
  PROVIDE(photo_post_lut_stock_notify = 0x406bd954);
}
