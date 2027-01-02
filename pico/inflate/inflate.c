// SPDX-License-Identifier: MIT
#include "inflate.h"
#include <stdbool.h>
#include <stddef.h>
#include <string.h>

enum { GO = 2 };  // next to INFLATE_MORE and INFLATE_END: the state has changed, go on

enum {
    HEAD,  // of the wrapper, byte by byte
    BLOCK,
    STORED_LENGTH,
    STORED_CHECK,
    STORED,
    TABLE,  // of a dynamic block: how many lengths follow
    CODE_LENGTHS,
    LENGTHS,
    REPEAT,
    SYMBOL,
    LENGTH_EXTRA,
    DISTANCE,
    DISTANCE_EXTRA,
    COPY,
    TRAILER,
    END,
    FAILED,
};

enum { FIXED_HEAD, FHCRC = 2, FEXTRA = 4, FNAME = 8, FCOMMENT = 16, RESERVED = 0xe0 };  // parts of the header of gzip, and their flags

enum { LITERALS = 256, LENGTH_CODES = 29, DISTANCE_CODES = 30, CODE_CODES = 19, LONGEST = 15 };

typedef struct {
    const uint8_t *start, *in, *end;
    uint32_t room;   // for output
    uint32_t fresh;  // bytes written that are not counted and summed yet
    bool starved;    // something needs more bits than the input has
} run_t;

static uint32_t smaller(uint32_t a, uint32_t b) {
    return a < b ? a : b;
}

static int fail(inflate_t *z, int error) {
    z->state = FAILED;
    z->error = error;
    return error;
}

// ---- Checksums ----------------------------------------------------------------------------------

static uint32_t crc32(uint32_t v, const uint8_t *p, uint32_t bytes) {
    static const uint32_t table[16] = {0x00000000, 0x1db71064, 0x3b6e20c8, 0x26d930ac, 0x76dc4190, 0x6b6b51f4,
                                       0x4db26158, 0x5005713c, 0xedb88320, 0xf00f9344, 0xd6d6a3e8, 0xcb61b38c,
                                       0x9b64c2b0, 0x86d3d2d4, 0xa00ae278, 0xbdbdf21c};
    for (; bytes--; p++) {
        v = v >> 4 ^ table[(v ^ *p) & 15];
        v = v >> 4 ^ table[(v ^ *p >> 4) & 15];
    }
    return v;
}

static uint32_t adler32(uint32_t v, const uint8_t *p, uint32_t bytes) {
    enum { BASE = 65521, MOST = 5552 };  // so many bytes of 255 fit in 32 bits
    uint32_t a = v & 0xffff, b = v >> 16;
    while (bytes) {
        uint32_t n = bytes < MOST ? bytes : MOST;
        bytes -= n;
        while (n--) {
            a += *p++;
            b += a;
        }
        a %= BASE;
        b %= BASE;
    }
    return b << 16 | a;
}

// ---- Output -------------------------------------------------------------------------------------

static uint32_t behind(const inflate_t *z, uint32_t back) {  // place in the window
    return z->at >= back ? z->at - back : z->at + z->size - back;
}

static void put(inflate_t *z, run_t *r, uint8_t byte) {
    z->window[z->at] = byte;
    if (++z->at == z->size)
        z->at = 0;
    r->room--;
    r->fresh++;
}

static void count_out(inflate_t *z, run_t *r) {
    uint32_t n = r->fresh, from = behind(z, n), first = n < z->size - from ? n : z->size - from;
    if (z->format == INFLATE_GZIP)
        z->check = crc32(crc32(z->check, z->window + from, first), z->window, n - first);
    else if (z->format == INFLATE_ZLIB)
        z->check = adler32(adler32(z->check, z->window + from, first), z->window, n - first);
    z->bytes += n;
    z->history = z->history + n < INFLATE_WINDOW_MAX ? z->history + n : INFLATE_WINDOW_MAX;
    r->fresh = 0;
}

void inflate_last(const inflate_t *z, uint32_t back, uint8_t *to, uint32_t bytes) {
    uint32_t from = behind(z, back), first = bytes < z->size - from ? bytes : z->size - from;
    memcpy(to, z->window + from, first);
    memcpy(to + first, z->window, bytes - first);
}

// ---- Bits ---------------------------------------------------------------------------------------

static bool need(inflate_t *z, run_t *r, unsigned bits) {  // at most 16
    while (z->bits < bits) {
        if (r->in == r->end) {
            r->starved = true;
            return false;
        }
        z->hold |= (uint32_t)*r->in++ << z->bits;
        z->bits += 8;
    }
    return true;
}

static uint32_t take(inflate_t *z, unsigned bits) {  // at most 16
    uint32_t v = z->hold & ((1u << bits) - 1);
    z->hold >>= bits;
    z->bits -= bits;
    return v;
}

static void to_byte(inflate_t *z) {
    take(z, z->bits & 7);
}

// decode() takes bytes before it knows that it needs them. At the end of a run those with no bit used go back, so that the
// input ends where the stream does. Not if the run starved: then all bits are needed, also those of an earlier run
static void give_back(inflate_t *z, run_t *r) {
    uint32_t n = r->starved ? 0 : smaller(z->bits >> 3, r->in - r->start);
    r->in -= n;
    z->bits -= 8 * n;
    z->hold &= (1u << z->bits) - 1;
}

// ---- Huffman codes ------------------------------------------------------------------------------
// The codes of a length are consecutive numbers, and those of the next length go on after them with one more bit. So
// how many there are of each length, and the symbols in this order, say everything

typedef struct {
    uint16_t *count, *symbol, *fast;
    uint8_t fast_bits;
} code_t;

static code_t literals(inflate_t *z) {  // and lengths; also the code of the code lengths
    return (code_t){z->lcount, z->lsymbol, z->lfast, INFLATE_FAST};
}

static code_t distances(inflate_t *z) {
    return (code_t){z->dcount, z->dsymbol, z->dfast, INFLATE_FAST_DISTANCE};
}

// For every value of the next fast_bits bits of the input that begins with a code of at most so many bits: its symbol
// and length. A code comes with its highest bit first, so it is turned around. 0 = a longer code, or none
static void build_fast(code_t c) {
    uint32_t code = 0, all = 1u << c.fast_bits;
    const uint16_t *symbol = c.symbol;
    memset(c.fast, 0, all * sizeof *c.fast);
    for (unsigned bits = 1; bits <= c.fast_bits; bits++, code <<= 1)
        for (unsigned n = c.count[bits]; n; n--, code++, symbol++) {
            uint32_t turned = 0;
            for (unsigned i = 0; i < bits; i++)
                turned |= (code >> i & 1) << (bits - 1 - i);
            for (; turned < all; turned += 1u << bits)
                c.fast[turned] = *symbol << 4 | bits;
        }
}

// Returns how many codes of the longest length stay unused: 0 = complete, negative = there are too many
static int build(code_t c, const uint8_t *length, unsigned n) {
    uint16_t *count = c.count, *symbol = c.symbol;
    uint16_t at[LONGEST + 1];
    int left = 1;
    memset(count, 0, (LONGEST + 1) * sizeof *count);
    for (unsigned i = 0; i < n; i++)
        count[length[i]]++;
    at[1] = 0;
    for (unsigned bits = 1; bits <= LONGEST; bits++) {
        left = left * 2 - count[bits];
        if (left < 0)
            return left;
        if (bits < LONGEST)
            at[bits + 1] = at[bits] + count[bits];
    }
    for (unsigned i = 0; i < n; i++)
        if (length[i])
            symbol[at[length[i]]++] = i;
    build_fast(c);
    return left;
}

// An incomplete set is allowed if it has one code of one bit or none at all: a block without copies needs no distances
static bool usable(int left, const uint16_t *count, unsigned n) {
    return !left || (left > 0 && count[0] + count[1] == n);
}

enum { SHORT = -1, NO_CODE = -2 };

// The next symbol. SHORT: the input ends in its code, and nothing is taken
static int decode(inflate_t *z, run_t *r, code_t c) {
    while (z->bits < c.fast_bits && r->in != r->end) {
        z->hold |= (uint32_t)*r->in++ << z->bits;
        z->bits += 8;
    }
    uint32_t found = c.fast[z->hold & ((1u << c.fast_bits) - 1)];
    if (found && (found & 15) <= z->bits) {
        take(z, found & 15);
        return found >> 4;
    }
    // A long code, or the input ends soon: bit by bit
    const uint16_t *count = c.count, *symbol = c.symbol;
    uint32_t code = 0, first = 0, index = 0;  // first: code of this length; index: its symbol
    uint32_t hold = z->hold, held = z->bits;  // what is left of them
    for (unsigned bits = 1; bits <= LONGEST; bits++) {
        if (!held) {
            if (!need(z, r, bits))
                return SHORT;
            hold = z->hold >> (bits - 1);
            held = z->bits - (bits - 1);
        }
        code |= hold & 1;
        hold >>= 1;
        held--;
        uint32_t n = count[bits];
        if (code - first < n) {
            take(z, bits);
            return symbol[index + code - first];
        }
        index += n;
        first = (first + n) << 1;
        code <<= 1;
    }
    return NO_CODE;
}

// ---- Wrappers -----------------------------------------------------------------------------------

static int gzip_part(inflate_t *z) {  // what follows in the header
    static const uint8_t order[] = {FEXTRA, FNAME, FCOMMENT, FHCRC};
    z->index = 0;
    for (unsigned i = 0; i < sizeof order; i++)
        if (z->flags & order[i]) {
            z->flags &= ~order[i];
            z->part = order[i];
            return GO;
        }
    z->check = ~0u;
    z->state = BLOCK;
    return GO;
}

static int gzip_head(inflate_t *z, uint8_t byte) {
    static const uint8_t begin[] = {0x1f, 0x8b, 8};  // 8: DEFLATE
    uint32_t i = z->index++;
    if (z->part == FHCRC) {
        if (byte != (~z->check >> 8 * i & 255))
            return fail(z, INFLATE_E_HEADER);
        return i ? gzip_part(z) : GO;
    }
    z->check = crc32(z->check, &byte, 1);
    switch (z->part) {
    case FIXED_HEAD:  // then flags, 4 bytes of time, 2 of no interest
        if ((i < sizeof begin && byte != begin[i]) || (i == 3 && byte & RESERVED))
            return fail(z, INFLATE_E_HEADER);
        if (i == 3)
            z->flags = byte;
        return i == 9 ? gzip_part(z) : GO;
    case FEXTRA:  // 2 bytes of length, then so many
        if (i < 2)
            z->length |= byte << 8 * i;
        return i >= 1 && i - 1 == z->length ? gzip_part(z) : GO;
    default:  // FNAME, FCOMMENT: up to a zero
        return byte ? GO : gzip_part(z);
    }
}

static int zlib_head(inflate_t *z, uint8_t byte) {
    if (!z->index++) {
        z->flags = byte;
        return GO;
    }
    bool deflate = (z->flags & 15) == 8 && z->flags >> 4 <= 7, dictionary = byte & 0x20;
    if (!deflate || (z->flags << 8 | byte) % 31 || dictionary)
        return fail(z, INFLATE_E_HEADER);
    z->state = BLOCK;
    return GO;
}

static int trailer(inflate_t *z, run_t *r) {
    static const uint8_t bytes[] = {[INFLATE_RAW] = 0, [INFLATE_ZLIB] = 4, [INFLATE_GZIP] = 8};
    count_out(z, r);
    if (z->index == bytes[z->format]) {
        z->state = END;
        return GO;
    }
    if (!need(z, r, 8))
        return INFLATE_MORE;
    uint32_t i = z->index++;
    uint32_t right = z->format == INFLATE_ZLIB ? z->check >> (24 - 8 * i) : i < 4 ? ~z->check >> 8 * i : z->bytes >> 8 * (i - 4);
    return take(z, 8) == (right & 255) ? GO : fail(z, INFLATE_E_CHECK);
}

// ---- Blocks -------------------------------------------------------------------------------------

static int after_block(inflate_t *z) {
    if (z->last) {
        to_byte(z);
        z->index = 0;
    }
    z->state = z->last ? TRAILER : BLOCK;
    return GO;
}

static int use_codes(inflate_t *z, unsigned lits, unsigned dists) {
    int left = build(literals(z), z->lengths, lits);
    if (!z->lengths[LITERALS] || !usable(left, z->lcount, lits))  // there must be an end of the block
        return fail(z, INFLATE_E_CODE);
    left = build(distances(z), z->lengths + lits, dists);
    if (!usable(left, z->dcount, dists))
        return fail(z, INFLATE_E_CODE);
    z->state = SYMBOL;
    return GO;
}

static int fixed_codes(inflate_t *z) {
    memset(z->lengths, 8, 288);
    memset(z->lengths + 144, 9, 112);
    memset(z->lengths + 256, 7, 24);
    memset(z->lengths + 288, 5, 32);
    return use_codes(z, 288, 32);
}

static int block(inflate_t *z, run_t *r) {
    if (!need(z, r, 3))
        return INFLATE_MORE;
    z->last = take(z, 1);
    switch (take(z, 2)) {
    case 0:
        to_byte(z);
        z->state = STORED_LENGTH;
        return GO;
    case 1:
        return fixed_codes(z);
    case 2:
        z->state = TABLE;
        return GO;
    default:
        return fail(z, INFLATE_E_BLOCK);
    }
}

static int stored_length(inflate_t *z, run_t *r) {  // twice: the second is the first with every bit turned over
    if (!need(z, r, 16))
        return INFLATE_MORE;
    uint32_t length = take(z, 16);
    if (z->state == STORED_CHECK && length != (z->length ^ 0xffffu))
        return fail(z, INFLATE_E_BLOCK);
    if (z->state == STORED_LENGTH)
        z->length = length;
    z->state++;
    return GO;
}

static int stored(inflate_t *z, run_t *r) {
    if (!z->length)  // no bits are held here: the two lengths took those that decode() had taken before their time
        return after_block(z);
    uint32_t n = smaller(smaller(z->length, r->end - r->in), smaller(r->room, z->size - z->at));
    if (!n)
        return INFLATE_MORE;
    memcpy(z->window + z->at, r->in, n);
    r->in += n;
    z->at = z->at + n == z->size ? 0 : z->at + n;
    z->length -= n;
    r->room -= n;
    r->fresh += n;
    return GO;
}

static int table(inflate_t *z, run_t *r) {
    if (!need(z, r, 14))
        return INFLATE_MORE;
    z->lits = take(z, 5) + 257;
    z->dists = take(z, 5) + 1;
    z->codes = take(z, 4) + 4;
    if (z->lits > LITERALS + 1 + LENGTH_CODES || z->dists > DISTANCE_CODES)
        return fail(z, INFLATE_E_CODE);
    memset(z->lengths, 0, CODE_CODES);
    z->index = 0;
    z->state = CODE_LENGTHS;
    return GO;
}

static int code_lengths(inflate_t *z, run_t *r) {
    static const uint8_t order[CODE_CODES] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
    while (z->index < z->codes) {
        if (!need(z, r, 3))
            return INFLATE_MORE;
        z->lengths[order[z->index++]] = take(z, 3);
    }
    if (build(literals(z), z->lengths, CODE_CODES))
        return fail(z, INFLATE_E_CODE);
    z->index = 0;
    z->state = LENGTHS;
    return GO;
}

static int lengths(inflate_t *z, run_t *r) {
    while (z->index < (uint32_t)z->lits + z->dists) {
        int s = decode(z, r, literals(z));
        if (s < 0)
            return s == SHORT ? INFLATE_MORE : fail(z, INFLATE_E_CODE);
        if (s >= 16) {
            z->symbol = s;
            z->state = REPEAT;
            return GO;
        }
        z->lengths[z->index++] = s;
    }
    return use_codes(z, z->lits, z->dists);
}

static int repeat(inflate_t *z, run_t *r) {  // 16: the length before 3 to 6 times, 17: 3 to 10 zeros, 18: 11 to 138
    unsigned bits = z->symbol == 16 ? 2 : z->symbol == 17 ? 3 : 7;
    if (!need(z, r, bits))
        return INFLATE_MORE;
    uint32_t n = take(z, bits) + (z->symbol == 18 ? 11 : 3);
    if ((z->symbol == 16 && !z->index) || z->index + n > (uint32_t)z->lits + z->dists)
        return fail(z, INFLATE_E_CODE);
    memset(z->lengths + z->index, z->symbol == 16 ? z->lengths[z->index - 1] : 0, n);
    z->index += n;
    z->state = LENGTHS;
    return GO;
}

static int symbols(inflate_t *z, run_t *r) {
    int s;
    for (;;) {
        if (!r->room)
            return INFLATE_MORE;
        s = decode(z, r, literals(z));
        if (s < 0)
            return s == SHORT ? INFLATE_MORE : fail(z, INFLATE_E_CODE);
        if (s == LITERALS)
            return after_block(z);
        if (s > LITERALS)
            break;
        put(z, r, s);
    }
    // Lengths 3 to 10 have a code each; then four codes share each further bit: 11, 13, 15, 17, 19, 23 ...; the last is 258
    unsigned i = s - LITERALS - 1;
    if (i >= LENGTH_CODES)
        return fail(z, INFLATE_E_CODE);
    z->extra = i < 8 || i == LENGTH_CODES - 1 ? 0 : i / 4 - 1;
    z->length = i == LENGTH_CODES - 1 ? 258 : i < 8 ? i + 3 : ((4 + (i & 3)) << z->extra) + 3;
    z->state = LENGTH_EXTRA;
    return GO;
}

static int length_extra(inflate_t *z, run_t *r) {
    if (!need(z, r, z->extra))
        return INFLATE_MORE;
    z->length += take(z, z->extra);
    z->state = DISTANCE;
    return GO;
}

static int distance(inflate_t *z, run_t *r) {
    int s = decode(z, r, distances(z));
    if (s < 0)
        return s == SHORT ? INFLATE_MORE : fail(z, INFLATE_E_CODE);
    if (s >= DISTANCE_CODES)
        return fail(z, INFLATE_E_CODE);
    // Distances 1 to 4 have a code each; then two codes share each further bit: 5, 7, 9, 13, 17, 25 ...
    z->extra = s < 2 ? 0 : s / 2 - 1;
    z->distance = s < 2 ? s + 1 : ((2 + (s & 1)) << z->extra) + 1;
    z->state = DISTANCE_EXTRA;
    return GO;
}

static int distance_extra(inflate_t *z, run_t *r) {
    if (!need(z, r, z->extra))
        return INFLATE_MORE;
    z->distance += take(z, z->extra);
    if (z->distance > z->history + r->fresh)
        return fail(z, INFLATE_E_DISTANCE);
    if (z->distance > z->size)
        return fail(z, INFLATE_E_WINDOW);
    z->state = COPY;
    return GO;
}

static int copy(inflate_t *z, run_t *r) {
    uint8_t *window = z->window;  // the compiler cannot know that writing there changes nothing else
    uint32_t size = z->size, at = z->at, from = behind(z, z->distance), n = smaller(z->length, r->room);
    for (uint32_t i = n; i; i--) {
        window[at] = window[from];
        if (++at == size)
            at = 0;
        if (++from == size)
            from = 0;
    }
    z->at = at;
    z->length -= n;
    r->room -= n;
    r->fresh += n;
    if (z->length)
        return INFLATE_MORE;
    z->state = SYMBOL;
    return GO;
}

static int head(inflate_t *z, run_t *r) {
    if (!need(z, r, 8))
        return INFLATE_MORE;
    uint8_t byte = take(z, 8);
    return z->format == INFLATE_GZIP ? gzip_head(z, byte) : zlib_head(z, byte);
}

static int step(inflate_t *z, run_t *r) {
    switch (z->state) {
    case HEAD:
        return head(z, r);
    case BLOCK:
        return block(z, r);
    case STORED_LENGTH:
    case STORED_CHECK:
        return stored_length(z, r);
    case STORED:
        return stored(z, r);
    case TABLE:
        return table(z, r);
    case CODE_LENGTHS:
        return code_lengths(z, r);
    case LENGTHS:
        return lengths(z, r);
    case REPEAT:
        return repeat(z, r);
    case SYMBOL:
        return symbols(z, r);
    case LENGTH_EXTRA:
        return length_extra(z, r);
    case DISTANCE:
        return distance(z, r);
    case DISTANCE_EXTRA:
        return distance_extra(z, r);
    case COPY:
        return copy(z, r);
    case TRAILER:
        return trailer(z, r);
    case END:
        return INFLATE_END;
    default:
        return z->error;
    }
}

void inflate_start(inflate_t *z, inflate_format_t format, uint8_t *window, uint32_t size) {
    memset(z, 0, offsetof(inflate_t, lcount));
    z->window = window;
    z->size = smaller(size, INFLATE_WINDOW_MAX);
    z->format = format;
    z->check = format == INFLATE_ZLIB ? 1 : ~0u;
    z->state = format == INFLATE_RAW ? BLOCK : HEAD;
}

int inflate_run(inflate_t *z, const uint8_t *in, uint32_t *in_bytes, uint32_t *out_bytes) {
    uint32_t room = smaller(*out_bytes, z->size);
    run_t r = {.start = in, .in = in, .end = in + *in_bytes, .room = room};
    int result;
    do
        result = step(z, &r);
    while (result == GO);
    give_back(z, &r);
    count_out(z, &r);
    *in_bytes = r.in - in;
    *out_bytes = room - r.room;
    return result;
}
