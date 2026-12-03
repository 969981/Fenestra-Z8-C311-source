/* SPDX-License-Identifier: GPL-3.0-only */
#include "post_lut_codec.h"
#include "../../modules/jpeg_lut/cube_frame.h"

enum {
    JPEG_LIMIT = 10000,
    IO_BYTES = 64 * 1024,
    SEGMENT_BYTES = 65533,
    ICC_BYTES = 256 * 1024,
    MPF_ENTRIES = SEGMENT_BYTES / 16,
    JPEG_SOI = 0xd8, JPEG_EOI = 0xd9, JPEG_SOS = 0xda,
    JPEG_SOF0 = 0xc0, JPEG_DHT = 0xc4, JPEG_DQT = 0xdb, JPEG_DRI = 0xdd,
    JPEG_APP0 = 0xe0, JPEG_APP1 = 0xe1, JPEG_APP2 = 0xe2, JPEG_APP14 = 0xee,
    JPEG_COM = 0xfe,
};

typedef struct {
    uint8_t values[256];
    /* Low byte is the symbol, high byte is the bit length (zero if slow). */
    uint16_t lookup[256];
    uint32_t limit[17];
    int32_t index[17];
    uint8_t present;
} Huffman;

typedef struct {
    uint16_t code[256];
    uint8_t length[256];
} EncoderTable;

typedef struct {
    uint8_t id, quant, dc, ac;
} Component;

typedef struct {
    uint32_t size, offset, index;
} MpEntry;

typedef struct {
    uint32_t offset, size;
} IccFragment;

typedef struct {
    int in_marker;
    uint32_t in_bits;
    /* Up to 7 pending bits, a 16-bit Huffman word and 10 amplitude bits. */
    uint64_t out_bits;
    unsigned in_count, out_count;
    unsigned width, height, h_samp, v_samp, restart;
    unsigned icc_total, icc_seen, icc_size;
    Component comp[3];
    uint8_t scan[3], have_quant[4], quant[4][64], quant_out[4][64];
    uint32_t quant_recip[4][64];
    int dc_in[3], dc_out[3];
    Huffman huff[2][4];
    EncoderTable enc[2][2];
    IccFragment icc_frag[256];
} JpegState;

typedef struct {
    const PostLutIo *io;
    const JpegCube *cube;
    uint32_t *cache;
    PostLutResult result;
    int error;
    uint32_t in_pos, in_len, out_len;
    int eof;
    unsigned identity, options;
    unsigned mp_little, mp_alignment, mp_count;
    uint64_t mp_src_base, mp_dst_base, mp_entry_base, input_limit;
    const uint8_t *thumbnail;
    unsigned thumb_pos, thumb_len, requantize;
    JpegState jpeg, jpeg_saved;
    uint8_t input[IO_BYTES], output[IO_BYTES];
    uint8_t segment[SEGMENT_BYTES];
    uint8_t icc[ICC_BYTES];
    MpEntry mp[MPF_ENTRIES];
    int32_t coeff[64], dct_tmp[64], dct_row[8];
    union {
        struct {
            uint8_t y[16][JPEG_LIMIT], cb[8][JPEG_LIMIT], cr[8][JPEG_LIMIT];
        };
        uint8_t profile[ICC_BYTES];
    };
} Codec;

_Static_assert(sizeof(Codec) <= 1536u * 1024u, "Plan A workspace ceiling");
_Static_assert(_Alignof(Codec) <= POST_LUT_WORKSPACE_ALIGN, "caller alignment");
_Static_assert((-1 >> 1) == -1, "fixed point requires arithmetic right shift");

static const uint8_t zigzag[64] = {
     0,  1,  8, 16,  9,  2,  3, 10,
    17, 24, 32, 25, 18, 11,  4,  5,
    12, 19, 26, 33, 40, 48, 41, 34,
    27, 20, 13,  6,  7, 14, 21, 28,
    35, 42, 49, 56, 57, 50, 43, 36,
    29, 22, 15, 23, 30, 37, 44, 51,
    58, 59, 52, 45, 38, 31, 39, 46,
    53, 60, 61, 54, 47, 55, 62, 63,
};

static void copy_bytes(uint8_t *dst, const uint8_t *src, uint32_t len) {
    for (uint32_t i = 0; i < len; ++i) dst[i] = src[i];
}

static int prefix(const uint8_t *data, unsigned size, const char *name, unsigned n) {
    if (size < n) return 0;
    for (unsigned i = 0; i < n; ++i) if (data[i] != (uint8_t)name[i]) return 0;
    return 1;
}

static int fail(Codec *s, int error) {
    if (!s->error) s->error = error;
    return s->error;
}

static int fill(Codec *s) {
    if (s->error || s->eof) return 0;
    int32_t n = s->io->read(s->io->ctx, s->input, IO_BYTES);
    if (n < 0 || n > IO_BYTES) {
        fail(s, POST_LUT_ERR_INPUT);
        return 0;
    }
    s->in_pos = 0;
    s->in_len = (uint32_t)n;
    s->eof = !n;
    return n != 0;
}

static inline int buffered_byte(Codec *s) {
    if (s->thumbnail)
        return s->thumb_pos == s->thumb_len ? -1 : s->thumbnail[s->thumb_pos++];
    if (s->input_limit && s->result.input_bytes == s->input_limit) return -1;
    if (s->in_pos == s->in_len && !fill(s)) return -1;
    ++s->result.input_bytes;
    return s->input[s->in_pos++];
}

/* Share the header/marker reader while inlining ordinary entropy bytes. */
static __attribute__((noinline)) int next_byte(Codec *s) {
    return buffered_byte(s);
}

static int read_bytes(Codec *s, uint8_t *dst, uint32_t len) {
    if (s->input_limit && len > s->input_limit - s->result.input_bytes)
        return fail(s, POST_LUT_ERR_MALFORMED);
    while (len) {
        if (s->in_pos == s->in_len && !fill(s)) return fail(s, POST_LUT_ERR_MALFORMED);
        uint32_t take = s->in_len - s->in_pos;
        if (take > len) take = len;
        copy_bytes(dst, s->input + s->in_pos, take);
        s->in_pos += take;
        s->result.input_bytes += take;
        dst += take;
        len -= take;
    }
    return 0;
}

static int flush(Codec *s) {
    if (s->error) return s->error;
    if (s->thumbnail) return fail(s, POST_LUT_ERR_OUTPUT);
    uint32_t pos = 0;
    while (pos < s->out_len) {
        int32_t n = s->io->write(s->io->ctx, s->output + pos, s->out_len - pos);
        if (n <= 0 || (uint32_t)n > s->out_len - pos) return fail(s, POST_LUT_ERR_OUTPUT);
        pos += (uint32_t)n;
        s->result.output_bytes += (uint32_t)n;
    }
    s->out_len = 0;
    return 0;
}

static uint64_t output_position(const Codec *s) {
    return s->result.output_bytes + s->out_len;
}

static inline void put_byte(Codec *s, unsigned value) {
    if (s->out_len == IO_BYTES && flush(s)) return;
    s->output[s->out_len++] = (uint8_t)value;
}

static void write_bytes(Codec *s, const uint8_t *src, uint32_t len) {
    while (len && !s->error) {
        if (s->out_len == IO_BYTES && flush(s)) return;
        uint32_t take = IO_BYTES - s->out_len;
        if (take > len) take = len;
        copy_bytes(s->output + s->out_len, src, take);
        s->out_len += take;
        src += take;
        len -= take;
    }
}

static void put_marker(Codec *s, unsigned code) {
    put_byte(s, 255);
    put_byte(s, code);
}

static void put_segment_header(Codec *s, unsigned code, unsigned size) {
    put_marker(s, code);
    put_byte(s, (size + 2) >> 8);
    put_byte(s, size + 2);
}

static void put_segment(Codec *s, unsigned code, const uint8_t *payload, unsigned size) {
    put_segment_header(s, code, size);
    write_bytes(s, payload, size);
}

static uint16_t u16(const uint8_t *p, int little) {
    return little ? (uint16_t)(p[0] | (p[1] << 8)) : (uint16_t)((p[0] << 8) | p[1]);
}

static uint32_t u32(const uint8_t *p, int little) {
    return little ? (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
                    ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24) :
                    ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                    ((uint32_t)p[2] << 8) | p[3];
}

static void put_u32(uint8_t *p, uint32_t n, int little) {
    for (unsigned i = 0; i < 4; ++i) p[little ? i : 3 - i] = (uint8_t)(n >> (8 * i));
}

static int read_marker(Codec *s) {
    if (next_byte(s) != 255) return fail(s, POST_LUT_ERR_MALFORMED);
    int id;
    do id = next_byte(s); while (id == 255);
    if (id < 0xc0) return fail(s, POST_LUT_ERR_MALFORMED);
    return id;
}

static void entropy_fill(Codec *s, unsigned need) {
    while (s->jpeg.in_count < need && !s->jpeg.in_marker && !s->error) {
        int byte = buffered_byte(s);
        if (byte == 255) {
            int marker = next_byte(s);
            if (marker == 255) {
                do marker = next_byte(s); while (marker == 255);
                if (!marker) marker = -1;
            }
            if (marker) {
                s->jpeg.in_marker = marker;
                return;
            }
        }
        if (byte < 0) {
            s->jpeg.in_marker = -1;
            return;
        }
        s->jpeg.in_bits = (s->jpeg.in_bits << 8) | (unsigned)byte;
        s->jpeg.in_count += 8;
    }
}

static unsigned low_bits(unsigned n) {
    return (1u << n) - 1u;
}

static int get_bits(Codec *s, unsigned n) {
    entropy_fill(s, n);
    if (s->jpeg.in_count < n) return fail(s, POST_LUT_ERR_MALFORMED);
    s->jpeg.in_count -= n;
    return (int)((s->jpeg.in_bits >> s->jpeg.in_count) & low_bits(n));
}

/* Check the required one-bit padding before every restart marker and EOI. */
static int entropy_marker(Codec *s) {
    if (s->jpeg.in_count > 7 || (s->jpeg.in_bits & low_bits(s->jpeg.in_count)) != low_bits(s->jpeg.in_count))
        return fail(s, POST_LUT_ERR_MALFORMED);
    s->jpeg.in_count = 0;
    s->jpeg.in_bits = 0;
    int marker = s->jpeg.in_marker;
    s->jpeg.in_marker = 0;
    if (marker < 0 || (marker && marker < 0xc0)) return fail(s, POST_LUT_ERR_MALFORMED);
    return marker ? marker : read_marker(s);
}

static inline void put_bits(Codec *s, unsigned bits, unsigned len) {
    s->jpeg.out_bits = (s->jpeg.out_bits << len) | bits;
    s->jpeg.out_count += len;
    while (s->jpeg.out_count >= 8) {
        s->jpeg.out_count -= 8;
        unsigned b = (unsigned)(s->jpeg.out_bits >> s->jpeg.out_count) & 255u;
        put_byte(s, b);
        if (b == 255u) put_byte(s, 0);
    }
}

static void finish_bits(Codec *s) {
    if (s->jpeg.out_count) {
        unsigned pad = 8u - s->jpeg.out_count;
        put_bits(s, low_bits(pad), pad);
    }
    s->jpeg.out_bits = 0;
}

/* JPEG Annex K standard complete encoder tables, in DHT wire format. */
static const uint8_t huff_00[] = {
    0x00, 0x00, 0x01, 0x05, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
    0x07, 0x08, 0x09, 0x0a, 0x0b,
};
static const uint8_t huff_10[] = {
    0x10, 0x00, 0x02, 0x01, 0x03, 0x03, 0x02, 0x04, 0x03, 0x05, 0x05, 0x04,
    0x04, 0x00, 0x00, 0x01, 0x7d, 0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05,
    0x12, 0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61, 0x07, 0x22, 0x71, 0x14,
    0x32, 0x81, 0x91, 0xa1, 0x08, 0x23, 0x42, 0xb1, 0xc1, 0x15, 0x52, 0xd1,
    0xf0, 0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0a, 0x16, 0x17, 0x18, 0x19,
    0x1a, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x34, 0x35, 0x36, 0x37, 0x38,
    0x39, 0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x53, 0x54,
    0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    0x69, 0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x83, 0x84,
    0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
    0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa,
    0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4,
    0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7,
    0xd8, 0xd9, 0xda, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9,
    0xea, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa,
};
static const uint8_t huff_01[] = {
    0x01, 0x00, 0x03, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
    0x07, 0x08, 0x09, 0x0a, 0x0b,
};
static const uint8_t huff_11[] = {
    0x11, 0x00, 0x02, 0x01, 0x02, 0x04, 0x04, 0x03, 0x04, 0x07, 0x05, 0x04,
    0x04, 0x00, 0x01, 0x02, 0x77, 0x00, 0x01, 0x02, 0x03, 0x11, 0x04, 0x05,
    0x21, 0x31, 0x06, 0x12, 0x41, 0x51, 0x07, 0x61, 0x71, 0x13, 0x22, 0x32,
    0x81, 0x08, 0x14, 0x42, 0x91, 0xa1, 0xb1, 0xc1, 0x09, 0x23, 0x33, 0x52,
    0xf0, 0x15, 0x62, 0x72, 0xd1, 0x0a, 0x16, 0x24, 0x34, 0xe1, 0x25, 0xf1,
    0x17, 0x18, 0x19, 0x1a, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x35, 0x36, 0x37,
    0x38, 0x39, 0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x53,
    0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64, 0x65, 0x66, 0x67,
    0x68, 0x69, 0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x82,
    0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95,
    0x96, 0x97, 0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8,
    0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2,
    0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4, 0xd5,
    0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8,
    0xe9, 0xea, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa,
};

static int parse_huffman(Codec *s, const uint8_t *p, unsigned len) {
    if (!len) return fail(s, POST_LUT_ERR_MALFORMED);
    while (len) {
        if (len < 17 || (p[0] >> 4) > 1 || (p[0] & 15) > 3)
            return fail(s, POST_LUT_ERR_MALFORMED);
        unsigned ac = p[0] >> 4;
        Huffman *h = &s->jpeg.huff[ac][p[0] & 15];
        for (unsigned i = 0; i < 256; ++i) h->lookup[i] = 0;
        uint32_t seen[8];
        for (unsigned i = 0; i < 8; ++i) seen[i] = 0;
        unsigned pos = 0, code = 0;
        for (unsigned n = 1; n <= 16; ++n) {
            unsigned count = p[n];
            /* Oversubscribed codes and the reserved all-ones code are invalid. */
            if (code + count >= (1u << n) || pos + count > 256 || pos + count > len - 17)
                return fail(s, POST_LUT_ERR_MALFORMED);
            h->index[n] = (int32_t)pos - (int32_t)code;
            h->limit[n] = count ? code + count : 0;
            for (unsigned j = 0; j < count; ++j) {
                unsigned value = p[17 + pos];
                unsigned bits = value & 15u;
                if ((!ac && value > 11) || (ac && (bits > 10 ||
                    (!bits && value != 0 && value != 0xf0))) ||
                    (seen[value >> 5] & (1u << (value & 31))))
                    return fail(s, POST_LUT_ERR_MALFORMED);
                seen[value >> 5] |= 1u << (value & 31);
                h->values[pos++] = (uint8_t)value;
                if (n <= 8) {
                    unsigned first = (code + j) << (8 - n);
                    unsigned limit = first + (1u << (8 - n));
                    for (unsigned k = first; k < limit; ++k)
                        h->lookup[k] = (uint16_t)((n << 8) | value);
                }
            }
            code = (code + count) << 1;
        }
        if (!pos) return fail(s, POST_LUT_ERR_MALFORMED);
        h->present = 1;
        p += 17 + pos;
        len -= 17 + pos;
    }
    return 0;
}

static int get_huffman(Codec *s, const Huffman *h) {
    entropy_fill(s, 8);
    if (s->jpeg.in_count >= 8) {
        unsigned item = h->lookup[(s->jpeg.in_bits >> (s->jpeg.in_count - 8)) & 255u];
        if (item) {
            s->jpeg.in_count -= item >> 8;
            return (int)(item & 255u);
        }
    }
    unsigned code = 0;
    for (unsigned n = 1; n <= 16; ++n) {
        int bit = get_bits(s, 1);
        if (bit < 0) return bit;
        code = (code << 1) | (unsigned)bit;
        if (code < h->limit[n]) {
            int32_t index = (int32_t)code + h->index[n];
            if ((uint32_t)index >= 256) break;
            return h->values[index];
        }
    }
    return fail(s, POST_LUT_ERR_MALFORMED);
}

static void encoder_huffman(Codec *s, const uint8_t *raw, unsigned size) {
    EncoderTable *h = &s->jpeg.enc[raw[0] >> 4][raw[0] & 15];
    unsigned code = 0, pos = 17;
    for (unsigned n = 1; n <= 16; ++n) {
        for (unsigned j = 0; j < raw[n]; ++j) {
            unsigned value = raw[pos++];
            h->code[value] = (uint16_t)code++;
            h->length[value] = (uint8_t)n;
        }
        code <<= 1;
    }
    put_segment(s, JPEG_DHT, raw, size);
}

static int parse_quant(Codec *s, const uint8_t *p, unsigned len) {
    if (!len) return fail(s, POST_LUT_ERR_MALFORMED);
    put_segment_header(s, JPEG_DQT, len);
    while (len) {
        unsigned id = p[0] & 15u;
        if (p[0] >> 4 || id > 3 || len < 65)
            return fail(s, POST_LUT_ERR_MALFORMED);
        put_byte(s, id);
        for (unsigned i = 0; i < 64; ++i) {
            unsigned q = p[i + 1], natural = zigzag[i];
            if (!q) return fail(s, POST_LUT_ERR_MALFORMED);
            s->jpeg.quant[id][natural] = (uint8_t)q;
            if (s->requantize) q = (q * 3 + 1) / 2;
            if (q > 255) q = 255;
            s->jpeg.quant_out[id][natural] = (uint8_t)q;
            /* Exact unsigned division by 8*q for the FDCT's <16384 range. */
            s->jpeg.quant_recip[id][natural] = UINT32_MAX / (8u * q) + 1u;
            put_byte(s, q);
        }
        s->jpeg.have_quant[id] = 1;
        p += 65;
        len -= 65;
    }
    return s->error;
}

static int receive(Codec *s, unsigned n) {
    if (!n) return 0;
    int value = get_bits(s, n);
    if (s->error) return 0;
    return value >= (1 << (n - 1)) ? value : value - (int)low_bits(n);
}

static int decode_block(Codec *s, unsigned c, int32_t coeff[64]) {
    const Component *component = &s->jpeg.comp[c];
    const Huffman *dc = &s->jpeg.huff[0][component->dc], *ac = &s->jpeg.huff[1][component->ac];
    const uint8_t *q = s->jpeg.quant[component->quant];
    for (unsigned i = 1; i < 64; ++i) coeff[i] = 0;
    int category = get_huffman(s, dc);
    if (category < 0) return category;
    int pred = s->jpeg.dc_in[c] + receive(s, (unsigned)category);
    if (pred < -1024 || pred > 1023) return fail(s, POST_LUT_ERR_MALFORMED);
    s->jpeg.dc_in[c] = pred;
    coeff[0] = pred * q[0];
    for (unsigned i = 1; i < 64;) {
        int symbol = get_huffman(s, ac);
        if (symbol < 0) return symbol;
        if (!symbol) break;
        i += (unsigned)symbol >> 4;
        if (i >= 64) return fail(s, POST_LUT_ERR_MALFORMED);
        unsigned index = zigzag[i++];
        coeff[index] = receive(s, (unsigned)symbol & 15u) * q[index];
        if (s->error) return s->error;
    }
    return s->error;
}

static unsigned magnitude_bits(unsigned n) {
    return (unsigned)(sizeof(unsigned) * 8u) - (unsigned)__builtin_clz(n | 1u) - !n;
}

static inline void put_value(Codec *s, const EncoderTable *h, unsigned run, int value) {
    unsigned abs_value = (unsigned)(value < 0 ? -value : value);
    unsigned len = magnitude_bits(abs_value);
    unsigned symbol = run | len;
    unsigned encoded = (unsigned)(value - (value < 0)) & low_bits(len);
    put_bits(s, ((unsigned)h->code[symbol] << len) | encoded, h->length[symbol] + len);
}

static void encode_block(Codec *s, unsigned c, const int32_t coeff[64]) {
    unsigned table = c != 0;
    const EncoderTable *dc = &s->jpeg.enc[0][table], *ac = &s->jpeg.enc[1][table];
    put_value(s, dc, 0, coeff[0] - s->jpeg.dc_out[c]);
    s->jpeg.dc_out[c] = coeff[0];
    unsigned run = 0;
    for (unsigned i = 1; i < 64; ++i) {
        int v = coeff[zigzag[i]];
        if (!v) {
            ++run;
            continue;
        }
        while (run >= 16) {
            put_bits(s, ac->code[0xf0], ac->length[0xf0]);
            run -= 16;
        }
        put_value(s, ac, run << 4, v);
        run = 0;
    }
    if (run) put_bits(s, ac->code[0], ac->length[0]);
}

/* Loeffler/Ligtenberg/Moschytz 12-multiply, separable 8-point DCT. The
 * constants use Q13 and the odd submatrix is symmetric, so forward and
 * inverse share its factorization. An intermediate Q2 retains precision.
 * The forward transform is scaled by eight until quantization. */
static inline int32_t descale(int64_t n, unsigned shift) {
    return (int32_t)((n + (INT64_C(1) << (shift - 1))) >> shift);
}

static inline void odd_dct(int64_t a, int64_t b, int64_t c, int64_t d, int64_t out[4]) {
    int64_t ad = -7373 * (a + d), bc = -20995 * (b + c);
    int64_t ac = a + c, bd = b + d;
    int64_t all = 9633 * (ac + bd);
    ac = all - 16069 * ac;
    bd = all - 3196 * bd;
    out[0] = 2446 * a + ad + ac;
    out[1] = 16819 * b + bc + bd;
    out[2] = 25172 * c + bc + ac;
    out[3] = 12299 * d + ad + bd;
}

static void fdct_line(const int32_t *src, int32_t *dst, unsigned stride, unsigned shift) {
    int a = src[0 * stride] + src[7 * stride], d = src[0 * stride] - src[7 * stride];
    int b = src[1 * stride] + src[6 * stride], c = src[1 * stride] - src[6 * stride];
    int e = src[2 * stride] + src[5 * stride], f = src[2 * stride] - src[5 * stride];
    int g = src[3 * stride] + src[4 * stride], h = src[3 * stride] - src[4 * stride];
    int dc = a + g, ac4 = b + e;
    int ac2 = a - g, ac6 = b - e;
    int turn = (ac2 + ac6) * 4433;
    int64_t odd[4];
    odd_dct(h, f, c, d, odd);
    dst[0 * stride] = descale((dc + ac4) * INT64_C(8192), shift);
    dst[4 * stride] = descale((dc - ac4) * INT64_C(8192), shift);
    dst[2 * stride] = descale(turn + ac2 * 6270, shift);
    dst[6 * stride] = descale(turn - ac6 * 15137, shift);
    dst[7 * stride] = descale(odd[0], shift);
    dst[5 * stride] = descale(odd[1], shift);
    dst[3 * stride] = descale(odd[2], shift);
    dst[1 * stride] = descale(odd[3], shift);
}

static void idct_line(const int32_t *src, int32_t *dst, unsigned stride, unsigned shift) {
    int64_t t0 = src[0 * stride], t4 = src[4 * stride];
    int64_t t2 = src[2 * stride], t6 = src[6 * stride];
    int64_t turn = (t2 + t6) * 4433;
    int64_t dc = (t0 + t4) * 8192, ac4 = (t0 - t4) * 8192;
    int64_t ac2 = turn + t2 * 6270, ac6 = turn - t6 * 15137;
    int64_t e0 = dc + ac2, e1 = ac4 + ac6, e2 = ac4 - ac6, e3 = dc - ac2;
    int64_t odd[4];
    odd_dct(src[7 * stride], src[5 * stride], src[3 * stride], src[1 * stride], odd);
    dst[0 * stride] = descale(e0 + odd[3], shift);
    dst[7 * stride] = descale(e0 - odd[3], shift);
    dst[1 * stride] = descale(e1 + odd[2], shift);
    dst[6 * stride] = descale(e1 - odd[2], shift);
    dst[2 * stride] = descale(e2 + odd[1], shift);
    dst[5 * stride] = descale(e2 - odd[1], shift);
    dst[3 * stride] = descale(e3 + odd[0], shift);
    dst[4 * stride] = descale(e3 - odd[0], shift);
}

static uint8_t clamp_sample(int v) {
    if (v < 0) return 0;
    if (v > 255) return 255;
    return (uint8_t)v;
}

static void inverse_dct(Codec *s, uint8_t dst[][JPEG_LIMIT], unsigned x) {
    const int32_t *coeff = s->coeff;
    int32_t *tmp = s->dct_tmp, *row = s->dct_row;
    for (unsigned i = 0; i < 8; ++i) {
        int ac = 0;
        for (unsigned j = 1; j < 8; ++j) ac |= coeff[i + j * 8];
        if (!ac) {
            int32_t dc = coeff[i] * 4;
            for (unsigned j = 0; j < 8; ++j) tmp[i + j * 8] = dc;
        } else {
            idct_line(coeff + i, tmp + i, 8, 11);
        }
    }
    for (unsigned i = 0; i < 8; ++i) {
        idct_line(tmp + i * 8, row, 1, 18);
        for (unsigned j = 0; j < 8; ++j) dst[i][x + j] = clamp_sample(row[j] + 128);
    }
}

static void forward_dct(Codec *s, uint8_t src[][JPEG_LIMIT], unsigned x, unsigned table) {
    const uint8_t *q = s->jpeg.quant_out[table];
    const uint32_t *recip = s->jpeg.quant_recip[table];
    int32_t *coeff = s->coeff, *tmp = s->dct_tmp, *row = s->dct_row;
    for (unsigned i = 0; i < 8; ++i) {
        for (unsigned j = 0; j < 8; ++j) row[j] = src[i][x + j] - 128;
        fdct_line(row, tmp + i * 8, 1, 11);
    }
    for (unsigned i = 0; i < 8; ++i) fdct_line(tmp + i, coeff + i, 8, 15);
    for (unsigned i = 0; i < 64; ++i) {
        int32_t v = coeff[i];
        uint32_t abs_v = (uint32_t)(v < 0 ? -v : v);
        unsigned magnitude = (unsigned)(((uint64_t)(abs_v + 4u * q[i]) * recip[i]) >> 32);
        if (i && magnitude > 1023) magnitude = 1023;
        coeff[i] = v < 0 ? -(int32_t)magnitude : (int32_t)magnitude;
    }
}

static int tiff_header(const uint8_t *data, unsigned size, int *little, unsigned *ifd) {
    if (size < 8) return 0;
    if (data[0] == 'I' && data[1] == 'I') *little = 1;
    else if (data[0] == 'M' && data[1] == 'M') *little = 0;
    else return 0;
    if (u16(data + 2, *little) != 42) return 0;
    *ifd = u32(data + 4, *little);
    return 1;
}

static int tiff_count(const uint8_t *data, unsigned size, unsigned ifd, int little) {
    if (ifd < 8 || ifd > size || size - ifd < 6) return -1;
    unsigned count = u16(data + ifd, little);
    return count <= (size - ifd - 6) / 12u ? (int)count : -1;
}

static int parse_exif(Codec *s, const uint8_t *data, unsigned size) {
    int little;
    unsigned ifd, exif_ifd = 0;
    if (!tiff_header(data, size, &little, &ifd)) return fail(s, POST_LUT_ERR_MALFORMED);
    for (unsigned directory = 0; directory < 2; ++directory) {
        int count = tiff_count(data, size, ifd, little);
        if (count < 0) return fail(s, POST_LUT_ERR_MALFORMED);
        int saw_color = 0;
        for (int i = 0; i < count; ++i) {
            const uint8_t *entry = data + ifd + 2 + (unsigned)i * 12;
            unsigned tag = u16(entry, little);
            if (!directory && tag == 0x8769) {
                if (exif_ifd || u16(entry + 2, little) != 4 || u32(entry + 4, little) != 1)
                    return fail(s, POST_LUT_ERR_MALFORMED);
                exif_ifd = u32(entry + 8, little);
                if (exif_ifd < 8 || exif_ifd == ifd) return fail(s, POST_LUT_ERR_MALFORMED);
            }
            if (tag == 0xa001) {
                if (saw_color || u16(entry + 2, little) != 3 || u32(entry + 4, little) != 1)
                    return fail(s, POST_LUT_ERR_MALFORMED);
                saw_color = 1;
                if (u16(entry + 8, little) != 1) return fail(s, POST_LUT_ERR_UNSUPPORTED);
            }
        }
        if (!exif_ifd) break;
        ifd = exif_ifd;
    }
    return 0;
}

static int save_icc_fragment(Codec *s, const uint8_t *p, unsigned size) {
    if (size <= 2 || !p[0] || p[0] > p[1] ||
        (s->jpeg.icc_total && s->jpeg.icc_total != p[1]) || s->jpeg.icc_frag[p[0]].size)
        return fail(s, POST_LUT_ERR_MALFORMED);
    s->jpeg.icc_total = p[1];
    ++s->jpeg.icc_seen;
    if (size - 2 > ICC_BYTES - s->jpeg.icc_size) return fail(s, POST_LUT_ERR_UNSUPPORTED);
    IccFragment *frag = &s->jpeg.icc_frag[p[0]];
    frag->size = size - 2;
    if (s->thumbnail) frag->offset = (unsigned)(p + 2 - s->thumbnail);
    else {
        frag->offset = s->jpeg.icc_size;
        copy_bytes(s->icc + frag->offset, p + 2, frag->size);
    }
    s->jpeg.icc_size += size - 2;
    return 0;
}

static int near_fixed(uint32_t value, unsigned expected, unsigned tolerance) {
    return value >= expected - (expected < tolerance ? expected : tolerance) &&
        value <= expected + tolerance;
}

static int srgb_curve(const uint8_t *p, unsigned size) {
    if (size < 12) return 0;
    if (prefix(p, size, "para", 4)) {
        unsigned fn = u16(p + 8, 0);
        static const uint32_t srgb_parameters[7] = {157286, 62119, 3417, 5072, 2651, 0, 0};
        if ((fn != 3 && fn != 4) || size < 12 + (fn == 3 ? 5u : 7u) * 4) return 0;
        for (unsigned i = 0; i < (fn == 3 ? 5u : 7u); ++i)
            if (!near_fixed(u32(p + 12 + i * 4, 0), srgb_parameters[i], 20)) return 0;
        return 1;
    }
    if (!prefix(p, size, "curv", 4)) return 0;
    unsigned n = u32(p + 8, 0);
    if (n < 2 || n > (size - 12) / 2) return 0;
    const uint8_t *samples = p + 12;
    for (unsigned i = 1; i < n; ++i)
        if (u16(samples + i * 2, 0) < u16(samples + (i - 1) * 2, 0)) return 0;
    static const uint16_t srgb_samples[17] = {
        0, 338, 940, 1923, 3334, 5215, 7603, 10530, 14027,
        18122, 22840, 28206, 34243, 40975, 48420, 56601, 65535,
    };
    for (unsigned i = 0; i < 17; ++i) {
        unsigned index = i * (n - 1), fraction = index & 15;
        index >>= 4;
        unsigned a = u16(samples + index * 2, 0);
        unsigned b = fraction ? u16(samples + (index + 1) * 2, 0) : a;
        if (!near_fixed((a * (16 - fraction) + b * fraction + 8) >> 4, srgb_samples[i], 155))
            return 0;
    }
    return 1;
}

static int validate_icc(Codec *s) {
    if (!s->jpeg.icc_total) return 0;
    if (s->jpeg.icc_seen != s->jpeg.icc_total || s->jpeg.icc_size < 132) return fail(s, POST_LUT_ERR_MALFORMED);
    unsigned size = s->jpeg.icc_size, pos = 0;
    const uint8_t *icc = s->thumbnail ? s->thumbnail : s->icc;
    for (unsigned i = 1; i <= s->jpeg.icc_total; ++i) {
        const IccFragment *frag = &s->jpeg.icc_frag[i];
        copy_bytes(s->profile + pos, icc + frag->offset, frag->size);
        pos += frag->size;
    }
    const uint8_t *p = s->profile;
    if (u32(p, 0) != size || !prefix(p + 36, size - 36, "acsp", 4))
        return fail(s, POST_LUT_ERR_MALFORMED);
    if ((p[8] != 2 && p[8] != 4) || !prefix(p + 16, size - 16, "RGB XYZ ", 8))
        return fail(s, POST_LUT_ERR_UNSUPPORTED);
    if (!prefix(p + 12, size - 12, "mntr", 4) &&
        !prefix(p + 12, size - 12, "scnr", 4) &&
        !prefix(p + 12, size - 12, "spac", 4)) return fail(s, POST_LUT_ERR_UNSUPPORTED);
    unsigned count = u32(p + 128, 0);
    if (count > (size - 132) / 12) return fail(s, POST_LUT_ERR_MALFORMED);
    unsigned first_data = 132 + count * 12, seen = 0;
    for (unsigned i = 0; i < count; ++i) {
        const uint8_t *tag = p + 132 + 12 * i;
        unsigned off = u32(tag + 4, 0), len = u32(tag + 8, 0);
        if (off < first_data || off > size || len > size - off || len < 8 || off % 4)
            return fail(s, POST_LUT_ERR_MALFORMED);
        if ((tag[0] == 'A' || tag[0] == 'B' || tag[0] == 'D') && tag[1] == '2' &&
            (tag[2] == 'A' || tag[2] == 'B' || tag[2] == 'D'))
            return fail(s, POST_LUT_ERR_UNSUPPORTED);
        unsigned c = tag[0] == 'r' ? 0 : (tag[0] == 'g' ? 1 : (tag[0] == 'b' ? 2 : 3));
        if (c == 3) continue;
        unsigned mask;
        if (prefix(tag + 1, 3, "XYZ", 3)) {
            static const uint16_t matrix[3][3] = {
                {0x6fa0, 0x38f5, 0x0390}, {0x6297, 0xb787, 0x18d9}, {0x249f, 0x0f84, 0xb6c3},
            };
            if (len < 20 || !prefix(p + off, len, "XYZ ", 4))
                return fail(s, POST_LUT_ERR_MALFORMED);
            for (unsigned axis = 0; axis < 3; ++axis)
                if (!near_fixed(u32(p + off + 8 + 4 * axis, 0), matrix[c][axis], 180))
                    return fail(s, POST_LUT_ERR_UNSUPPORTED);
            mask = 1u << c;
        } else if (prefix(tag + 1, 3, "TRC", 3)) {
            if (!srgb_curve(p + off, len)) return fail(s, POST_LUT_ERR_UNSUPPORTED);
            mask = 8u << c;
        } else continue;
        if (seen & mask) return fail(s, POST_LUT_ERR_MALFORMED);
        seen |= mask;
    }
    return seen == 63 ? 0 : fail(s, POST_LUT_ERR_UNSUPPORTED);
}

static uint64_t align_512(uint64_t n) {
    return (n + 511u) & ~UINT64_C(511);
}

static int parse_mpf(Codec *s, const uint8_t *p, unsigned size) {
    if (!s->io->patch) return fail(s, POST_LUT_ERR_ARGUMENT);
    if (s->mp_count || s->thumbnail || s->input_limit) return fail(s, POST_LUT_ERR_MALFORMED);
    int little;
    unsigned ifd;
    if (!tiff_header(p, size, &little, &ifd)) return fail(s, POST_LUT_ERR_MALFORMED);
    int count = tiff_count(p, size, ifd, little);
    if (count < 0) return fail(s, POST_LUT_ERR_MALFORMED);
    unsigned seen = 0, images = 0, index = 0, bytes = 0;
    for (int i = 0; i < count; ++i) {
        const uint8_t *tag = p + ifd + 2 + (unsigned)i * 12;
        unsigned id = u16(tag, little), type = u16(tag + 2, little), n = u32(tag + 4, little), bit;
        if (id == 0xb000) {
            if (type != 7 || n != 4) return fail(s, POST_LUT_ERR_MALFORMED);
            if (!prefix(tag + 8, 4, "0100", 4)) return fail(s, POST_LUT_ERR_UNSUPPORTED);
            bit = 1;
        } else if (id == 0xb001) {
            if (type != 4 || n != 1) return fail(s, POST_LUT_ERR_MALFORMED);
            images = u32(tag + 8, little);
            bit = 2;
        } else if (id == 0xb002) {
            if (type != 7) return fail(s, POST_LUT_ERR_MALFORMED);
            bytes = n;
            index = u32(tag + 8, little);
            bit = 4;
        } else continue;
        if (seen & bit) return fail(s, POST_LUT_ERR_MALFORMED);
        seen |= bit;
    }
    if (seen != 7 || !images || images > MPF_ENTRIES || bytes != 16u * images ||
        index < ifd + 2 + (unsigned)count * 12 + 4 ||
        index > size || bytes > size - index) return fail(s, POST_LUT_ERR_MALFORMED);

    s->mp_little = (unsigned)little;
    s->mp_count = images;
    s->mp_src_base = s->result.input_bytes - size;
    s->mp_dst_base = output_position(s) + 8;
    s->mp_entry_base = s->mp_dst_base + index;
    for (unsigned i = 0; i < images; ++i) {
        const uint8_t *entry = p + index + 16u * i;
        MpEntry current;
        current.size = u32(entry + 4, little);
        current.offset = u32(entry + 8, little);
        current.index = i;
        if (current.size < 4 || (!i && current.offset) || (i && !current.offset))
            return fail(s, POST_LUT_ERR_MALFORMED);
        /* Keep the original index for patches while walking children in file order. */
        unsigned pos = i;
        while (pos > 1 && current.offset < s->mp[pos - 1].offset) {
            s->mp[pos] = s->mp[pos - 1];
            --pos;
        }
        s->mp[pos] = current;
    }
    uint64_t previous_end = s->mp[0].size;
    s->mp_alignment = images > 1 ? 512u : 0;
    for (unsigned i = 1; i < images; ++i) {
        uint64_t start = s->mp_src_base + s->mp[i].offset;
        if (start < previous_end) return fail(s, POST_LUT_ERR_MALFORMED);
        if (align_512(previous_end) != start) s->mp_alignment = 0;
        previous_end = start + s->mp[i].size;
    }
    s->result.mpf_images = images;
    return 0;
}

static int parse_frame(Codec *s, const uint8_t *p, unsigned size) {
    if (s->jpeg.width || size < 6 || size != 6u + 3u * p[5])
        return fail(s, POST_LUT_ERR_MALFORMED);
    if (p[0] != 8 || p[5] != 3) return fail(s, POST_LUT_ERR_UNSUPPORTED);
    unsigned height = u16(p + 1, 0), width = u16(p + 3, 0);
    if (!width || !height) return fail(s, POST_LUT_ERR_MALFORMED);
    if (width > JPEG_LIMIT || height > JPEG_LIMIT) return fail(s, POST_LUT_ERR_UNSUPPORTED);
    unsigned h = p[7] >> 4, v = p[7] & 15u;
    if (p[10] != 0x11 || p[13] != 0x11 ||
        !((h == 2 && (v == 1 || v == 2)) || (h == 1 && v == 1)))
        return fail(s, POST_LUT_ERR_UNSUPPORTED);
    if ((p[6] == 'R' && p[9] == 'G' && p[12] == 'B') ||
        (p[6] == 'r' && p[9] == 'g' && p[12] == 'b'))
        return fail(s, POST_LUT_ERR_UNSUPPORTED);
    for (unsigned c = 0; c < 3; ++c) {
        unsigned id = p[6 + 3 * c], q = p[8 + 3 * c];
        if (q > 3) return fail(s, POST_LUT_ERR_MALFORMED);
        for (unsigned i = 0; i < c; ++i)
            if (id == s->jpeg.comp[i].id) return fail(s, POST_LUT_ERR_MALFORMED);
        s->jpeg.comp[c].id = (uint8_t)id;
        s->jpeg.comp[c].quant = (uint8_t)q;
    }
    s->jpeg.width = width;
    s->jpeg.height = height;
    s->jpeg.h_samp = h;
    s->jpeg.v_samp = v;
    if (!s->input_limit && !s->thumbnail) {
        s->result.width = width;
        s->result.height = height;
        s->result.h_samp = h;
        s->result.v_samp = v;
    }
    return 0;
}

static int start_scan(Codec *s, const uint8_t *p, unsigned size) {
    if (!s->jpeg.width || !size || size != 4u + 2u * p[0])
        return fail(s, POST_LUT_ERR_MALFORMED);
    if (p[0] != 3 || p[7] != 0 || p[8] != 63 || p[9] != 0)
        return fail(s, POST_LUT_ERR_UNSUPPORTED);
    unsigned seen = 0;
    uint8_t scan[10];
    copy_bytes(scan, p, sizeof(scan));
    for (unsigned i = 0; i < 3; ++i) {
        unsigned c = 0;
        while (c < 3 && s->jpeg.comp[c].id != p[1 + 2 * i]) ++c;
        unsigned dc = p[2 + 2 * i] >> 4, ac = p[2 + 2 * i] & 15u;
        if (c == 3 || (seen & (1u << c)) || dc > 3 || ac > 3 ||
            !s->jpeg.huff[0][dc].present || !s->jpeg.huff[1][ac].present || !s->jpeg.have_quant[s->jpeg.comp[c].quant])
            return fail(s, POST_LUT_ERR_MALFORMED);
        seen |= 1u << c;
        s->jpeg.scan[i] = (uint8_t)c;
        s->jpeg.comp[c].dc = (uint8_t)dc;
        s->jpeg.comp[c].ac = (uint8_t)ac;
        scan[2 + 2 * i] = c ? 0x11 : 0x00;
    }
    if (validate_icc(s)) return s->error;
    encoder_huffman(s, huff_00, sizeof(huff_00));
    encoder_huffman(s, huff_10, sizeof(huff_10));
    encoder_huffman(s, huff_01, sizeof(huff_01));
    encoder_huffman(s, huff_11, sizeof(huff_11));
    put_segment(s, JPEG_SOS, scan, sizeof(scan));
    return s->error;
}

static int grade_exif_thumbnail(Codec *s, uint8_t *tiff, unsigned size);

static int app_segment(Codec *s, unsigned marker, const uint8_t *p, unsigned len) {
    if (marker == JPEG_APP1 && prefix(p, len, "Exif\0\0", 6)) {
        if (parse_exif(s, p + 6, len - 6)) return s->error;
        if (!s->thumbnail && (s->options & POST_LUT_OPT_GRADE_PREVIEWS))
            return grade_exif_thumbnail(s, s->segment + 6, len - 6);
    }
    if (marker == JPEG_APP2) {
        if (prefix(p, len, "ICC_PROFILE\0", 12)) return save_icc_fragment(s, p + 12, len - 12);
        if (prefix(p, len, "MPF\0", 4)) return parse_mpf(s, p + 4, len - 4);
    }
    if (marker == JPEG_APP14 && prefix(p, len, "Adobe", 5)) {
        if (len < 12) return fail(s, POST_LUT_ERR_MALFORMED);
        if (p[11] != 1) return fail(s, POST_LUT_ERR_UNSUPPORTED);
    }
    return 0;
}

static int read_header(Codec *s) {
    if (next_byte(s) != 255 || next_byte(s) != JPEG_SOI)
        return fail(s, POST_LUT_ERR_MALFORMED);
    put_marker(s, JPEG_SOI);
    while (!s->error) {
        int marker = read_marker(s);
        if (marker < 0) return marker;
        if ((marker >= 0xc1 && marker <= 0xcf && marker != JPEG_DHT) ||
            marker == 0xdc || marker == 0xde || marker == 0xdf)
            return fail(s, POST_LUT_ERR_UNSUPPORTED);
        int app = marker >= JPEG_APP0 && marker <= 0xef;
        if (!app && marker != JPEG_SOF0 && marker != JPEG_DHT && marker != JPEG_DQT &&
            marker != JPEG_DRI && marker != JPEG_SOS && marker != JPEG_COM)
            return fail(s, POST_LUT_ERR_MALFORMED);
        int hi = next_byte(s), lo = next_byte(s);
        if (hi < 0 || lo < 0 || hi * 256 + lo < 2)
            return fail(s, POST_LUT_ERR_MALFORMED);
        unsigned len = (unsigned)(hi * 256 + lo - 2);
        const uint8_t *p = s->segment;
        if (s->thumbnail) {
            if (len > s->thumb_len - s->thumb_pos) return fail(s, POST_LUT_ERR_MALFORMED);
            p = s->thumbnail + s->thumb_pos;
            s->thumb_pos += len;
        } else if (read_bytes(s, s->segment, len)) return s->error;
        if (marker == JPEG_SOS) return start_scan(s, p, len);
        if (marker == JPEG_DHT) {
            if (parse_huffman(s, p, len)) return s->error;
            continue;
        }
        if (marker == JPEG_SOF0 && parse_frame(s, p, len)) return s->error;
        if (marker == JPEG_DQT) {
            if (parse_quant(s, p, len)) return s->error;
            continue;
        }
        if (marker == JPEG_DRI) {
            if (len != 2) return fail(s, POST_LUT_ERR_MALFORMED);
            s->jpeg.restart = u16(p, 0);
        }
        if (app && app_segment(s, (unsigned)marker, p, len)) return s->error;
        put_segment(s, (unsigned)marker, p, len);
    }
    return s->error;
}

static int cube_valid(const JpegCube *cube) {
    if (!cube) return 0;
    unsigned n = cube->grid;
    if (n < 2 || n > CUBE_MAX_GRID || cube->count != n * n * n) return 0;
    for (unsigned c = 0; c < 3; ++c) {
        if (cube->low[c] >= cube->high[c]) return 0;
        for (unsigned i = 0; i < 256; ++i) {
            if (cube->axis[c][i] > (n - 1) * 256u ||
                (i && cube->axis[c][i] < cube->axis[c][i - 1])) return 0;
        }
    }
    return 1;
}

static int cube_is_identity(const JpegCube *cube) {
    for (unsigned c = 0; c < 3; ++c)
        if (cube->low[c] != 0 || cube->high[c] != 1000000) return 0;
    unsigned grid = cube->grid;
    uint16_t identity[CUBE_MAX_GRID];
    for (unsigned i = 0; i < grid; ++i)
        identity[i] = (uint16_t)((i * 65535u + (grid - 1) / 2u) / (grid - 1));
    unsigned pos = 0;
    for (unsigned b = 0; b < grid; ++b)
        for (unsigned g = 0; g < grid; ++g)
            for (unsigned r = 0; r < grid; ++r, ++pos) {
                const uint16_t *rgb = cube->rgb[pos];
                /* A text CUBE can round a grid point by one Q16 unit. */
                if ((unsigned)(rgb[0] - identity[r] + 1) > 2 ||
                    (unsigned)(rgb[1] - identity[g] + 1) > 2 ||
                    (unsigned)(rgb[2] - identity[b] + 1) > 2) return 0;
            }
    return 1;
}

static inline uint32_t grade_sample(Codec *s, unsigned y, unsigned cb, unsigned cr) {
    if (!s->cache) return jpeg_cube_sample(s->cube, y, jpeg_cube_chroma(cb, cr));
    /* Same tagged one-pixel cache as cube_frame.c. */
    unsigned tag = 1u + (cb >> 6) + ((cr >> 6) << 2);
    uint32_t *slot = s->cache + (((cr & 63u) << 14) | ((cb & 63u) << 8) | y);
    uint32_t value = __atomic_load_n(slot, __ATOMIC_RELAXED);
    if ((value >> 24) != tag) {
        value = (tag << 24) | jpeg_cube_sample(s->cube, y, jpeg_cube_chroma(cb, cr));
        __atomic_store_n(slot, value, __ATOMIC_RELAXED);
    }
    return value;
}

_Static_assert(__atomic_always_lock_free(sizeof(uint32_t), 0), "cache words must be atomic");

static void extend_edges(uint8_t plane[][JPEG_LIMIT], unsigned width, unsigned rows,
                         unsigned padded_width, unsigned padded_rows) {
    for (unsigned y = 0; y < rows; ++y) {
        uint8_t edge = plane[y][width - 1];
        for (unsigned x = width; x < padded_width; ++x) plane[y][x] = edge;
    }
    for (unsigned y = rows; y < padded_rows; ++y)
        copy_bytes(plane[y], plane[rows - 1], padded_width);
}

static void grade_strip(Codec *s, unsigned rows, unsigned cols) {
    unsigned h = s->jpeg.h_samp, v = s->jpeg.v_samp;
    unsigned width = s->jpeg.width;
    unsigned chroma_width = (width + h - 1) / h, chroma_rows = (rows + v - 1) / v;
    for (unsigned y = 0; y < chroma_rows; ++y) {
        unsigned first_y = y * v;
        unsigned cell_h = rows - first_y < v ? rows - first_y : v;
        for (unsigned x = 0; x < chroma_width; ++x) {
            unsigned first_x = x * h;
            unsigned cell_w = width - first_x < h ? width - first_x : h;
            unsigned cb = s->cb[y][x], cr = s->cr[y][x];
            unsigned sum_cb = 0, sum_cr = 0, count = cell_h * cell_w;
            for (unsigned dy = 0; dy < cell_h; ++dy) {
                for (unsigned dx = 0; dx < cell_w; ++dx) {
                    uint8_t *p = &s->y[first_y + dy][first_x + dx];
                    uint32_t value = grade_sample(s, *p, cb, cr);
                    *p = (uint8_t)value;
                    sum_cb += (value >> 8) & 255;
                    sum_cr += (value >> 16) & 255;
                }
            }
            /* Rounded average matches cube_frame's 4:2:2 pairs. A missing
             * pixel is replicated at odd edges, leaving this average intact. */
            s->cb[y][x] = (uint8_t)((sum_cb + count / 2) / count);
            s->cr[y][x] = (uint8_t)((sum_cr + count / 2) / count);
        }
    }
    extend_edges(s->y, width, rows, cols * 8 * h, 8 * v);
    extend_edges(s->cb, chroma_width, chroma_rows, cols * 8, 8);
    extend_edges(s->cr, chroma_width, chroma_rows, cols * 8, 8);
}

static int transform_mcu(Codec *s, unsigned column, int encode) {
    for (unsigned i = 0; i < 3; ++i) {
        unsigned c = s->jpeg.scan[i];
        unsigned h = c ? 1u : s->jpeg.h_samp;
        unsigned v = c ? 1u : s->jpeg.v_samp;
        uint8_t (*plane)[JPEG_LIMIT] = c == 0 ? s->y : (c == 1 ? s->cb : s->cr);
        for (unsigned dy = 0; dy < v; ++dy) {
            for (unsigned dx = 0; dx < h; ++dx) {
                unsigned x = (column * h + dx) * 8;
                if (encode) {
                    forward_dct(s, plane + dy * 8, x, s->jpeg.comp[c].quant);
                    encode_block(s, c, s->coeff);
                    if (s->error) return s->error;
                } else {
                    if (decode_block(s, c, s->coeff)) return s->error;
                    inverse_dct(s, plane + dy * 8, x);
                }
            }
        }
    }
    return 0;
}

static int cancelled(Codec *s) {
    if (s->io->check_cancel && s->io->check_cancel(s->io->ctx))
        return fail(s, POST_LUT_ERR_CANCELLED);
    return 0;
}

static int process_scan(Codec *s) {
    unsigned mcu_width = 8 * s->jpeg.h_samp, mcu_height = 8 * s->jpeg.v_samp;
    unsigned cols = (s->jpeg.width + mcu_width - 1) / mcu_width;
    unsigned left = s->jpeg.height;
    unsigned read_remaining = s->jpeg.restart, write_remaining = s->jpeg.restart;
    unsigned rst_in = 0, rst_out = 0;
    while (left) {
        unsigned rows = left < mcu_height ? left : mcu_height;
        for (unsigned x = 0; x < cols; ++x) {
            if (s->jpeg.restart && !read_remaining--) {
                int expected = (int)(0xd0u + rst_in);
                if (entropy_marker(s) != expected) return fail(s, POST_LUT_ERR_MALFORMED);
                rst_in = (rst_in + 1u) & 7u;
                read_remaining = s->jpeg.restart - 1;
                s->jpeg.dc_in[0] = s->jpeg.dc_in[1] = s->jpeg.dc_in[2] = 0;
            }
            if (transform_mcu(s, x, 0)) return s->error;
        }
        /* A true identity leaves native JPEG samples unchanged, including
         * YCbCr values outside the representable 8-bit RGB gamut. */
        if (!s->identity) grade_strip(s, rows, cols);
        for (unsigned x = 0; x < cols; ++x) {
            if (s->jpeg.restart && !write_remaining--) {
                finish_bits(s);
                put_marker(s, 0xd0u + rst_out);
                rst_out = (rst_out + 1u) & 7u;
                write_remaining = s->jpeg.restart - 1;
                s->jpeg.dc_out[0] = s->jpeg.dc_out[1] = s->jpeg.dc_out[2] = 0;
            }
            if (transform_mcu(s, x, 1)) return s->error;
        }
        if (!s->thumbnail && !s->input_limit) ++s->result.mcu_rows_done;
        if (cancelled(s)) return s->error;
        left -= rows;
    }
    int end = entropy_marker(s);
    if (end != JPEG_EOI) {
        if (end == JPEG_SOS || end == JPEG_DHT || end == JPEG_DRI ||
            end == JPEG_DQT || end == JPEG_COM || (end >= JPEG_APP0 && end <= 0xef))
            return fail(s, POST_LUT_ERR_UNSUPPORTED);
        return fail(s, POST_LUT_ERR_MALFORMED);
    }
    finish_bits(s);
    put_marker(s, JPEG_EOI);
    return s->error;
}

static void reset_jpeg(Codec *s) {
    JpegState *j = &s->jpeg;
    for (size_t i = 0; i < offsetof(JpegState, comp); ++i) ((uint8_t *)j)[i] = 0;
    for (unsigned i = 0; i < 4; ++i) {
        j->have_quant[i] = 0;
        j->huff[0][i].present = j->huff[1][i].present = 0;
    }
    for (unsigned i = 0; i < 3; ++i) j->dc_in[i] = j->dc_out[i] = 0;
    for (unsigned i = 0; i < 256; ++i) j->icc_frag[i].size = 0;
}

typedef struct {
    unsigned ifd, offset, length, length_field;
} ThumbSlot;

static int overlaps_slot(const ThumbSlot *slot, unsigned start, unsigned end) {
    return (start < slot->offset + slot->length && end > slot->offset) ||
           (start < slot->length_field + 4 && end > slot->length_field);
}

/* Guard both writable ranges against directory or out-of-line value aliases,
 * including the opaque MakerNote. Only follow standard EXIF directory links. */
static int tiff_slot_safe(const uint8_t *tiff, unsigned size, int little,
                          unsigned ifd, const ThumbSlot *slot, unsigned depth) {
    if (depth > 2) return 0;
    int count = tiff_count(tiff, size, ifd, little);
    if (count < 0) return 0;
    unsigned end = ifd + 2 + (unsigned)count * 12, links = 0;
    if (ifd != slot->ifd && overlaps_slot(slot, ifd, end + 4)) return 0;
    if (depth && u32(tiff + end, little)) return 0;
    for (unsigned pos = ifd + 2; pos < end; pos += 12) {
        const uint8_t *tag = tiff + pos;
        unsigned id = u16(tag, little), type = u16(tag + 2, little);
        unsigned n = u32(tag + 4, little), value = u32(tag + 8, little);
        static const uint8_t widths[] = {0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8, 4};
        if (!type || type >= sizeof(widths) || n > size / widths[type]) return 0;
        unsigned len = n * widths[type];
        if (len > 4 && (value < 8 || value > size || len > size - value ||
                        overlaps_slot(slot, value, value + len))) return 0;
        if (id == 0x8769 || id == 0x8825 || id == 0xa005) {
            unsigned bit = id == 0x8769 ? 1u : (id == 0x8825 ? 2u : 4u);
            if ((links & bit) || type != 4 || n != 1 || value == slot->ifd ||
                !tiff_slot_safe(tiff, size, little, value, slot, depth + 1)) return 0;
            links |= bit;
        }
        if (id == 0x014a || id == 0x0111 || id == 0x0144 ||
            (ifd != slot->ifd && (id == 0x0201 || id == 0x0202))) return 0;
    }
    return 1;
}

static int grade_exif_thumbnail(Codec *s, uint8_t *tiff, unsigned size) {
    int little;
    unsigned ifd0;
    if (!tiff_header(tiff, size, &little, &ifd0)) return 0;
    int count = tiff_count(tiff, size, ifd0, little);
    if (count < 0) return 0;
    unsigned ifd = u32(tiff + ifd0 + 2 + (unsigned)count * 12, little);
    if (!ifd) return 0;
    ThumbSlot slot = {ifd, 0, 0, 0};
    count = tiff_count(tiff, size, ifd, little);
    if (count < 0 || ifd == ifd0) goto skipped;
    unsigned end = ifd + 2 + (unsigned)count * 12, found = 0;
    if (u32(tiff + end, little)) goto skipped;
    for (unsigned pos = ifd + 2; pos < end; pos += 12) {
        const uint8_t *tag = tiff + pos;
        unsigned id = u16(tag, little), type = u16(tag + 2, little), bit;
        if (id == 0x0201 || id == 0x0202) {
            if (type != 4) goto skipped;
            if (id == 0x0201) {
                slot.offset = u32(tag + 8, little);
                bit = 1;
            } else {
                slot.length = u32(tag + 8, little);
                slot.length_field = pos + 8;
                bit = 2;
            }
        } else if (id == 0x0103) {
            if (type != 3 || u16(tag + 8, little) != 6) goto skipped;
            bit = 4;
        } else continue;
        if ((found & bit) || u32(tag + 4, little) != 1) goto skipped;
        found |= bit;
    }
    if ((found & 3) != 3 || slot.offset < end + 4 || slot.offset > size ||
        slot.length < 4 || slot.length > size - slot.offset ||
        !tiff_slot_safe(tiff, size, little, ifd0, &slot, 0) ||
        !tiff_slot_safe(tiff, size, little, ifd, &slot, 0)) goto skipped;

    /* Flush the outer stream once, then use its write buffer as thumbnail
     * scratch. The in-memory header reader leaves the outer APP1 intact. */
    if (flush(s)) return s->error;
    copy_bytes((uint8_t *)&s->jpeg_saved, (const uint8_t *)&s->jpeg, sizeof(s->jpeg));
    s->thumbnail = tiff + slot.offset;
    s->thumb_len = slot.length;
    for (;;) {
        reset_jpeg(s);
        s->thumb_pos = s->out_len = 0;
        if (!read_header(s) && !process_scan(s) && s->thumb_pos != s->thumb_len)
            fail(s, POST_LUT_ERR_MALFORMED);
        if (s->requantize || (s->error != POST_LUT_ERR_OUTPUT &&
            (s->error || s->out_len <= slot.length))) break;
        s->error = 0;
        s->requantize = 1;
    }
    int fits = !s->error && s->out_len <= slot.length;
    if (fits) {
        uint8_t *dst = tiff + slot.offset;
        copy_bytes(dst, s->output, s->out_len);
        for (unsigned i = s->out_len; i < slot.length; ++i) dst[i] = 0;
        put_u32(tiff + slot.length_field, s->out_len, little);
        ++s->result.thumbnail_graded;
        s->result.thumbnail_requantized += s->requantize;
    }
    s->thumbnail = 0;
    s->out_len = s->requantize = 0;
    copy_bytes((uint8_t *)&s->jpeg, (const uint8_t *)&s->jpeg_saved, sizeof(s->jpeg));
    if (s->error == POST_LUT_ERR_CANCELLED) return s->error;
    s->error = 0;
    if (fits) return 0;
skipped:
    ++s->result.thumbnail_skipped;
    return 0;
}

static int transfer_tail(Codec *s, uint64_t len, int all) {
    while ((len || all) && !s->error) {
        if (s->in_pos == s->in_len && !fill(s))
            return all ? s->error : fail(s, POST_LUT_ERR_MALFORMED);
        uint32_t take = s->in_len - s->in_pos;
        if (!all && take > len) take = (uint32_t)len;
        write_bytes(s, s->input + s->in_pos, take);
        s->in_pos += take;
        s->result.input_bytes += take;
        if (!all) len -= take;
    }
    return s->error;
}

static int copy_mpf_gap(Codec *s, uint64_t gap) {
    if (!s->mp_alignment) return transfer_tail(s, gap, 0);
    /* Nikon pads its children to 512 bytes. Recreate those zero gaps at
     * the new boundaries. Retain data in any non-padding gap verbatim. */
    if (gap > 511) return fail(s, POST_LUT_ERR_MALFORMED);
    if (read_bytes(s, s->segment, (uint32_t)gap)) return s->error;
    for (unsigned i = 0; i < gap; ++i) {
        if (s->segment[i]) {
            s->mp_alignment = 0;
            write_bytes(s, s->segment, (uint32_t)gap);
            return s->error;
        }
    }
    unsigned pad = (unsigned)(align_512(output_position(s)) - output_position(s));
    for (unsigned i = 0; i < pad; ++i) put_byte(s, 0);
    return s->error;
}

static int copy_child(Codec *s, uint32_t size) {
    if (next_byte(s) != 255 || next_byte(s) != JPEG_SOI)
        return fail(s, POST_LUT_ERR_MALFORMED);
    put_marker(s, JPEG_SOI);
    if (transfer_tail(s, size - 4, 0)) return s->error;
    if (next_byte(s) != 255 || next_byte(s) != JPEG_EOI)
        return fail(s, POST_LUT_ERR_MALFORMED);
    put_marker(s, JPEG_EOI);
    return s->error;
}

static int grade_child(Codec *s, uint32_t size) {
    s->input_limit = s->result.input_bytes + size;
    reset_jpeg(s);
    if (read_header(s) || process_scan(s)) return s->error;
    if (s->result.input_bytes != s->input_limit) return fail(s, POST_LUT_ERR_MALFORMED);
    s->input_limit = 0;
    ++s->result.previews_graded;
    return 0;
}

static int finish_mpf(Codec *s) {
    if (s->mp_count) {
        if (s->mp[0].size != s->result.primary_input_bytes)
            return fail(s, POST_LUT_ERR_MALFORMED);
        if (s->result.primary_output_bytes > UINT32_MAX)
            return fail(s, POST_LUT_ERR_UNSUPPORTED);
        s->mp[0].size = (uint32_t)s->result.primary_output_bytes;
        for (unsigned i = 1; i < s->mp_count; ++i) {
            MpEntry *entry = &s->mp[i];
            uint64_t absolute = s->mp_src_base + entry->offset;
            if (absolute < s->result.input_bytes) return fail(s, POST_LUT_ERR_MALFORMED);
            if (copy_mpf_gap(s, absolute - s->result.input_bytes)) return s->error;
            uint64_t start = output_position(s), offset = start - s->mp_dst_base;
            if (offset > UINT32_MAX) return fail(s, POST_LUT_ERR_UNSUPPORTED);
            if (s->options & POST_LUT_OPT_GRADE_PREVIEWS) {
                if (grade_child(s, entry->size)) return s->error;
            } else if (copy_child(s, entry->size)) return s->error;
            uint64_t size = output_position(s) - start;
            if (size > UINT32_MAX) return fail(s, POST_LUT_ERR_UNSUPPORTED);
            entry->size = (uint32_t)size;
            entry->offset = (uint32_t)offset;
        }
    }
    if (transfer_tail(s, 0, 1) || flush(s)) return s->error;
    for (unsigned i = 0; i < s->mp_count; ++i) {
        uint8_t bytes[8];
        const MpEntry *entry = &s->mp[i];
        uint64_t field = s->mp_entry_base + 16u * entry->index + 4;
        put_u32(bytes, entry->size, (int)s->mp_little);
        put_u32(bytes + 4, entry->offset, (int)s->mp_little);
        if (s->io->patch(s->io->ctx, field, bytes, sizeof(bytes)))
            return fail(s, POST_LUT_ERR_OUTPUT);
    }
    return 0;
}

size_t post_lut_workspace_size(void) {
    return sizeof(Codec);
}

int post_lut_process_ex(void *workspace, size_t workspace_size,
                        const PostLutIo *io, const JpegCube *cube,
                        uint32_t *cache, PostLutResult *result, uint32_t options) {
    if (result)
        for (size_t i = 0; i < sizeof(*result); ++i) ((uint8_t *)result)[i] = 0;
    if (!workspace || workspace_size < sizeof(Codec) ||
        (uintptr_t)workspace % POST_LUT_WORKSPACE_ALIGN) return POST_LUT_ERR_WORKSPACE;
    if ((options & ~(uint32_t)POST_LUT_OPT_GRADE_PREVIEWS) || !io || !io->read || !io->write ||
        !cube_valid(cube) ||
        (cache && (uintptr_t)cache % _Alignof(uint32_t))) return POST_LUT_ERR_ARGUMENT;

    Codec *s = workspace;
    for (size_t i = 0; i < offsetof(Codec, input); ++i) ((uint8_t *)s)[i] = 0;
    s->io = io;
    s->cube = cube;
    s->cache = cache;
    s->options = options;
    if (!cancelled(s)) {
        s->identity = (unsigned)cube_is_identity(cube);
        if (!read_header(s) && !process_scan(s)) {
            s->result.primary_input_bytes = s->result.input_bytes;
            if (!flush(s)) {
                s->result.primary_output_bytes = s->result.output_bytes;
                finish_mpf(s);
            }
        }
    }
    if (result) copy_bytes((uint8_t *)result, (const uint8_t *)&s->result, sizeof(*result));
    return s->error;
}

int post_lut_process(void *workspace, size_t workspace_size,
                     const PostLutIo *io, const JpegCube *cube,
                     uint32_t *cache, PostLutResult *result) {
    return post_lut_process_ex(workspace, workspace_size, io, cube, cache, result,
                               POST_LUT_OPT_GRADE_PREVIEWS);
}
