/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef FX_Z8_POST_LUT_CARD_H
#define FX_Z8_POST_LUT_CARD_H

#include <stdint.h>

#define PHOTO_POST_CARD_COLLISION UINT32_C(0x80000020)
#define PHOTO_POST_CARD_DEFERRED UINT32_C(0xfffffffe)

/* With from == NULL, create a new writable file and return its descriptor.
 * Otherwise publish from to an absent destination, on the same volume. The
 * caller holds a card admission reference. Callbacks may inspect admission
 * and mount state only. On a failed or unsafe probe close, *created carries
 * the descriptor to quarantine, including when admission was revoked. */
uint32_t photo_post_lut_mutate_absent(const char *path, const char *from, int32_t *created,
                                     int (*admitted)(void), int (*same_mount)(void));

#endif
