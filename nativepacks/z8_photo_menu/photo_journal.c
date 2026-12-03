/* SPDX-License-Identifier: GPL-3.0-only */
#include "photo_menu.h"
#include "fenestra_memory.h"

static const char *const slots[] = {"FXPHOTO0.CFG", "FXPHOTO1.CFG", "FXPHOTO.TMP"};

void photo_card_path(char drive, const char *relative, char *out) {
    memcpy(out, "A:\\FENESTRA\\", 12);
    out[0] = drive;
    size_t i = 0;
    do { out[12 + i] = relative[i]; } while (relative[i++]);
}

uint32_t photo_crc32(const uint8_t *data, size_t bytes) {
    uint32_t crc = UINT32_MAX;
    for (size_t i = 0; i < bytes; ++i) {
        crc ^= data[i];
        for (unsigned bit = 0; bit < 8; ++bit)
            crc = (crc >> 1) ^ ((0u - (crc & 1u)) & UINT32_C(0xedb88320));
    }
    return ~crc;
}

static uint64_t read_le(const uint8_t *data, size_t bytes) {
    uint64_t value = 0;
    for (size_t i = 0; i < bytes; ++i) value |= (uint64_t)data[i] << (i * 8);
    return value;
}

static void write_le(uint8_t *data, size_t bytes, uint64_t value) {
    for (size_t i = 0; i < bytes; ++i) data[i] = (uint8_t)(value >> (i * 8));
}

FxResult photo_choice_read(const uint8_t *data, size_t bytes, PhotoChoice *out) {
    int legacy = bytes == PHOTO_RECORD_V1_BYTES;
    if (!legacy && bytes != PHOTO_RECORD_BYTES) return FX_INTEGRITY;
    size_t capacity = legacy ? FX_Z8_LUT_NAME_BYTES : FX_Z8_LUT_PATH_BYTES;
    uint64_t version = read_le(data + 8, 2);
    if (memcmp(data, "FXPHOTO\0", 8) || (legacy ? version != 1u : (version != 2u && version != 3u)) ||
        read_le(data + 10, 2) != bytes || !read_le(data + 12, 8) ||
        data[20] > 1 || data[21] >= capacity || data[23] || data[22] > (version == 3u) ||
        read_le(data + bytes - 8, 4) || read_le(data + bytes - 4, 4) != photo_crc32(data, bytes - 4))
        return FX_INTEGRITY;
    const char *path = (const char *)(data + 24);
    size_t path_bytes = data[21];
    if (data[20] != (path_bytes != 0)) return FX_INTEGRITY;
    for (size_t i = 0; i < capacity; ++i)
        if ((i < path_bytes) != (path[i] != 0)) return FX_INTEGRITY;
    if (path_bytes && !(legacy ? fx_z8_lut_name(path) : fx_z8_lut_path(path))) return FX_INTEGRITY;
    out->generation = read_le(data + 12, 8);
    out->preview_enabled = version == 3u ? data[22] : 1u;
    memset(out->path, 0, sizeof(out->path));
    memcpy(out->path, path, path_bytes);
    return FX_OK;
}

FxResult photo_choice_write(const PhotoChoice *choice, uint8_t data[PHOTO_RECORD_BYTES]) {
    if (!choice->generation || choice->preview_enabled > 1u ||
        (choice->path[0] && !fx_z8_lut_path(choice->path))) return FX_ARGUMENT;
    size_t path_bytes = 0;
    while (choice->path[path_bytes]) ++path_bytes;
    memset(data, 0, PHOTO_RECORD_BYTES);
    memcpy(data, "FXPHOTO\0", 8);
    data[8] = 3;
    data[10] = PHOTO_RECORD_BYTES;
    write_le(data + 12, 8, choice->generation);
    data[20] = (uint8_t)(path_bytes != 0);
    data[21] = (uint8_t)path_bytes;
    data[22] = (uint8_t)choice->preview_enabled;
    memcpy(data + 24, choice->path, path_bytes);
    write_le(data + PHOTO_RECORD_BYTES - 4, 4, photo_crc32(data, PHOTO_RECORD_BYTES - 4));
    return FX_OK;
}

typedef struct {
    uint8_t data[PHOTO_RECORD_BYTES + 1];
    uint32_t bytes;
    int present, complete;
} SlotImage;

/* Keep short reads, including the EOF probe, on the same aligned buffer.
 * An oversized file is invalid and cannot be matched for safe removal. */
static FxResult read_image(const PhotoFileIO *io, const char *name, SlotImage *out) {
    memset(out, 0, sizeof(*out));
    if (!io->current(io->context)) return FX_STALE;
    int32_t fd = -1;
    FxResult rc = io->open(io->context, name, 0, &fd);
    if (rc == FX_EMPTY) return io->current(io->context) ? FX_OK : FX_STALE;
    if (rc != FX_OK) return rc;
    out->present = 1;
    _Alignas(64) uint8_t bounce[128];
    while (1) {
        if (!io->current(io->context)) { rc = FX_STALE; break; }
        uint32_t amount = 0;
        uint32_t remaining = (uint32_t)sizeof(out->data) - out->bytes;
        uint32_t request = remaining ? remaining : 1;
        rc = io->read(io->context, fd, bounce, request, &amount);
        if (rc != FX_OK) break;
        if (amount > request) { rc = FX_INTEGRITY; break; }
        if (!amount) { out->complete = 1; break; }
        if (!remaining) break;
        memcpy(out->data + out->bytes, bounce, amount);
        out->bytes += amount;
    }
    if (io->close(io->context, fd) != FX_OK) return FX_CLOSE;
    if (rc != FX_OK) return rc;
    return io->current(io->context) ? FX_OK : FX_STALE;
}

static int same_choice(const PhotoChoice *a, const PhotoChoice *b) {
    return a->generation == b->generation && a->preview_enabled == b->preview_enabled &&
           !memcmp(a->path, b->path, sizeof(a->path));
}

static FxResult inspect(const PhotoFileIO *io, char drive, PhotoJournal *out,
                        SlotImage images[2], int saving) {
    if (drive != 'A' && drive != 'B') return FX_ARGUMENT;
    memset(out, 0, sizeof(*out));
    out->choice.preview_enabled = 1;
    PhotoChoice choices[2];
    int valid[2], corrupt = 0;
    for (unsigned i = 0; i < 2; ++i) {
        char file[PHOTO_PATH_BYTES];
        photo_card_path(drive, slots[i], file);
        SlotImage *image = &images[i];
        FxResult rc = read_image(io, file, image);
        if (rc != FX_OK) return rc;
        valid[i] = image->present && image->complete &&
            photo_choice_read(image->data, image->bytes, &choices[i]) == FX_OK;
        corrupt |= image->present && !valid[i];
    }
    if (!valid[0] && !valid[1]) return corrupt && !saving ? FX_INTEGRITY : FX_EMPTY;
    unsigned newest = !valid[0] || (valid[1] && choices[1].generation > choices[0].generation);
    if (valid[0] && valid[1] && choices[0].generation == choices[1].generation &&
        !same_choice(&choices[0], &choices[1])) return FX_INTEGRITY;
    out->choice = choices[newest];
    out->slot = newest;
    return FX_OK;
}

FxResult photo_journal_load(const PhotoFileIO *io, char drive, PhotoJournal *out) {
    SlotImage images[2];
    return inspect(io, drive, out, images, 0);
}

static FxResult exists(const PhotoFileIO *io, const char *name) {
    if (!io->current(io->context)) return FX_STALE;
    int32_t fd = -1;
    FxResult rc = io->open(io->context, name, 0, &fd);
    if (rc != FX_OK) return rc == FX_EMPTY && !io->current(io->context) ? FX_STALE : rc;
    if (io->close(io->context, fd) != FX_OK) return FX_CLOSE;
    return io->current(io->context) ? FX_OK : FX_STALE;
}

FxResult photo_file_exists(const PhotoFileIO *io, char drive, const char *path) {
    if ((drive != 'A' && drive != 'B') || !fx_z8_lut_path(path)) return FX_ARGUMENT;
    char file[PHOTO_PATH_BYTES];
    photo_card_path(drive, path, file);
    return exists(io, file);
}

static FxResult ensure_absent(const PhotoFileIO *io, const char *name) {
    FxResult rc = exists(io, name);
    if (rc == FX_EMPTY) return FX_OK;
    if (rc != FX_OK) return rc;
    if (!io->current(io->context)) return FX_STALE;
    rc = io->remove(io->context, name);
    if (rc != FX_OK) return rc;
    rc = exists(io, name);
    return rc == FX_EMPTY ? FX_OK : rc == FX_OK ? FX_INTEGRITY : rc;
}

static FxResult verify(const PhotoFileIO *io, const char *name, const SlotImage *expected) {
    SlotImage actual;
    FxResult rc = read_image(io, name, &actual);
    if (rc != FX_OK) return rc;
    if (actual.present != expected->present || (actual.present &&
        (!actual.complete || !expected->complete || actual.bytes != expected->bytes ||
         memcmp(actual.data, expected->data, actual.bytes)))) return FX_STALE;
    return FX_OK;
}

FxResult photo_journal_save(const PhotoFileIO *io, char drive, const char *path, uint32_t preview_enabled) {
    if (preview_enabled > 1u || (path && path[0] && !fx_z8_lut_path(path))) return FX_ARGUMENT;
    PhotoJournal active;
    SlotImage before[2];
    FxResult initial = inspect(io, drive, &active, before, 1);
    if (initial != FX_OK && initial != FX_EMPTY) return initial;
    if (active.choice.generation == UINT64_MAX) return FX_BOUNDS;
    PhotoChoice next = {.generation = active.choice.generation + 1, .preview_enabled = preview_enabled};
    if (!path) path = active.choice.path;
    for (size_t i = 0; path[i]; ++i) next.path[i] = path[i];
    SlotImage written = {.bytes = PHOTO_RECORD_BYTES, .present = 1, .complete = 1};
    FxResult rc = photo_choice_write(&next, written.data);
    if (rc != FX_OK) return rc;
    char temp[PHOTO_PATH_BYTES], dest[PHOTO_PATH_BYTES], peer[PHOTO_PATH_BYTES];
    unsigned target = initial == FX_EMPTY ? 0u : active.slot ^ 1u;
    photo_card_path(drive, slots[2], temp);
    photo_card_path(drive, slots[target], dest);
    photo_card_path(drive, slots[target ^ 1u], peer);
    rc = ensure_absent(io, temp);
    if (rc != FX_OK) return rc;
    if (!io->current(io->context)) return FX_STALE;
    int32_t fd = -1;
    rc = io->open(io->context, temp, 0x101, &fd);
    if (rc != FX_OK) return rc;
    uint32_t amount = 0;
    rc = io->current(io->context) ? io->write(io->context, fd, written.data, written.bytes, &amount) : FX_STALE;
    if (io->close(io->context, fd) != FX_OK) return FX_CLOSE;
    if (rc != FX_OK) return rc;
    if (amount != written.bytes) return FX_IO;
    rc = verify(io, temp, &written);
    if (rc != FX_OK) return rc;
    /* Drive letters are reused on remount. Compare both slots byte for byte
     * and re-open our temp after the comparison, with the transaction gate
     * still open. Each firmware pathname operation owns its own lock. */
    rc = verify(io, peer, &before[target ^ 1u]);
    if (rc != FX_OK) return rc;
    rc = verify(io, dest, &before[target]);
    if (rc != FX_OK) return rc;
    rc = verify(io, temp, &written);
    if (rc != FX_OK) return rc;
    if (!io->current(io->context)) return FX_STALE;
    if (before[target].present) {
        rc = io->remove(io->context, dest);
        if (rc != FX_OK) return rc;
        rc = verify(io, temp, &written);
        if (rc != FX_OK) return rc;
        rc = verify(io, dest, &(SlotImage){0});
        if (rc != FX_OK) return rc;
    }
    if (!io->current(io->context)) return FX_STALE;
    rc = io->rename(io->context, temp, dest);
    return rc == FX_OK ? verify(io, dest, &written) : rc;
}
