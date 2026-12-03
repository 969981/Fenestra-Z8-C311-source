/* SPDX-License-Identifier: GPL-3.0-only */
#include <stdatomic.h>
#include <stddef.h>
#include "post_lut_card.h"

#ifdef FX_POST_LUT_TEST
void *post_lut_test_native(uintptr_t address);
#define NATIVE(address) post_lut_test_native((uintptr_t)(address))
#else
#define NATIVE(address) ((uintptr_t)(address))
#endif

#define FILESYSTEM_LOCK UINT64_C(0xa02e81dd8)
#define FILESYSTEM_WAITERS 12u
#define FILESYSTEM_UNLOCK ((void (*)(void *))NATIVE(0x40d2bf60u))
#define OPEN_LOCKED ((uint32_t (*)(const char *, uint32_t, uint32_t))NATIVE(0x408b6878u))
#define CLOSE_LOCKED ((uint32_t (*)(int32_t))NATIVE(0x408b7ff0u))
#define RENAME_LOCKED ((uint32_t (*)(const char *, const char *))NATIVE(0x408b8d48u))

static int fenestra_path(const char *path) {
    static const char directory[] = ":\\FENESTRA\\";
    if (!path || (*path != 'A' && *path != 'B')) return 0;
    for (unsigned i = 0; i < sizeof(directory) - 1u; ++i)
        if (path[i + 1u] != directory[i]) return 0;
    for (const char *part = path + sizeof(directory); *part; ++part)
        if (*part == '.' && (part[1] == '.' || part[1] == '\\')) return 0;
    return path[sizeof(directory)] != '\0';
}

static int is_descriptor(uint32_t status) {
    return (status >> 16) <= 1u && (status & 0xffffu) <= 0x1du;
}

uint32_t photo_post_lut_mutate_absent(const char *path, const char *from, int32_t *created,
                                     int (*admitted)(void), int (*same_mount)(void)) {
    *created = -1;
    if (!fenestra_path(path) || (from && (!fenestra_path(from) || from[0] != path[0])))
        return UINT32_C(0x80000004);
    if (!admitted() || !same_mount()) return PHOTO_POST_CARD_DEFERRED;

    /* Nikon's lock increments its waiter count and proceeds directly when
     * it changes -1 to 0. Claim only that idle state, so the low-priority
     * worker can defer without ever waiting in Nikon's semaphore. */
    uint8_t *lock = (uint8_t *)NATIVE(FILESYSTEM_LOCK);
    _Atomic int32_t *waiters = (_Atomic int32_t *)(void *)(lock + FILESYSTEM_WAITERS);
    int32_t idle = -1;
    if (!atomic_compare_exchange_weak_explicit(waiters, &idle, 0, memory_order_acquire, memory_order_relaxed))
        return PHOTO_POST_CARD_DEFERRED;

    uint32_t status = PHOTO_POST_CARD_DEFERRED;
    if (admitted() && same_mount()) {
        uint32_t probe = OPEN_LOCKED(path, 0, 0);
        if (is_descriptor(probe)) {
            if (same_mount()) status = CLOSE_LOCKED((int32_t)probe);
            if (status) *created = (int32_t)probe;
            else status = PHOTO_POST_CARD_COLLISION;
        } else if (probe != UINT32_C(0x80000010)) {
            status = probe;
        } else if (admitted() && same_mount()) {
            if (from) {
                status = RENAME_LOCKED(from, path);
            } else {
                status = OPEN_LOCKED(path, 0x101u, 0);
                if (is_descriptor(status)) {
                    *created = (int32_t)status;
                    status = 0;
                }
            }
        }
    }
    FILESYSTEM_UNLOCK(lock);
    return status;
}
