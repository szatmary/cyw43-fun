// SPDX-License-Identifier: MIT
// pico/inflate on a PC, for tests/deflate_native.py. Cases come on stdin, each six numbers of 32 bits and the packed bytes:
// format, size of the window, bytes of input and room for output in each run (0 = random, from the seed), seed, length.
// The answer to each: result, input used, bytes that came out, and these. A result of INFLATE_MORE says that the stream
// was too short. Built with -DFUZZ it is a target of libFuzzer that compares with zlib.
#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "inflate.h"

static uint32_t seed;

static uint32_t below(uint32_t n) {
    seed = seed * 1103515245 + 12345;
    return (seed >> 8) % n;
}

typedef struct {
    int result;
    uint32_t used, bytes;
    uint8_t *out;
} outcome_t;

// Everything has exactly its size on the heap, so that the sanitizer sees each byte outside of it
static outcome_t unpack(inflate_format_t format, uint32_t size, uint32_t in_piece, uint32_t out_piece, const uint8_t *in,
                        uint32_t length) {
    inflate_t *z = malloc(sizeof *z);
    uint8_t *window = malloc(size);
    uint32_t held = size < INFLATE_WINDOW_MAX ? size : INFLATE_WINDOW_MAX, space = 1 << 16;
    outcome_t o = {.out = malloc(space)};
    memset(z, 0xaa, sizeof *z);
    inflate_start(z, format, window, size);
    for (bool ended = false;;) {
        uint32_t piece = in_piece ? in_piece : below(2) ? below(5) : below(3000), room = out_piece ? out_piece : below(2) ? below(5) : below(70000);
        if (piece > length - o.used)
            piece = length - o.used;
        uint8_t *copy = malloc(piece);
        memcpy(copy, in + o.used, piece);
        uint32_t used = piece, wrote = room;
        o.result = inflate_run(z, copy, &used, &wrote);
        free(copy);
        assert(used <= piece && wrote <= room && wrote <= held);
        assert(o.result != INFLATE_MORE || used == piece || wrote == (room < held ? room : held));
        assert(!ended || (!used && !wrote));
        if (o.bytes + wrote > space)
            o.out = realloc(o.out, space = 2 * space + wrote);
        inflate_last(z, wrote, o.out + o.bytes, wrote);
        o.used += used;
        o.bytes += wrote;
        if (ended || (o.result == INFLATE_MORE && o.used == length && !wrote && room))
            break;
        ended = o.result != INFLATE_MORE;  // one more run: the result stays, and nothing moves
    }
    free(window);
    free(z);
    return o;
}

#ifndef FUZZ
static bool get(void *to, size_t bytes) {
    return fread(to, 1, bytes, stdin) == bytes;
}

int main(void) {
    uint32_t h[6];
    while (get(h, sizeof h)) {
        uint8_t *in = malloc(h[5]);
        assert(get(in, h[5]));
        seed = h[4];
        outcome_t o = unpack(h[0], h[1], h[2], h[3], in, h[5]);
        fwrite(&o, 12, 1, stdout);
        fwrite(o.out, 1, o.bytes, stdout);
        fflush(stdout);
        free(o.out);
        free(in);
    }
}
#else
#include <zlib.h>

// The first four bytes choose format, window and pieces. With the whole window ours and zlib end the same way; with less
// ours may give up, but what it gave out before is right
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t bytes) {
    static const int wbits[] = {[INFLATE_RAW] = -15, [INFLATE_ZLIB] = 15, [INFLATE_GZIP] = 31};
    static uint8_t theirs[1 << 20];
    if (bytes < 4)
        return 0;
    inflate_format_t format = data[0] % 3;
    uint32_t size = data[1] & 1 ? INFLATE_WINDOW_MAX : 1 + (data[1] >> 1) * (data[2] + 1);
    seed = data[2] << 8 | data[3];
    const uint8_t *in = data + 4;
    uint32_t length = bytes - 4;
    z_stream s = {.next_in = (Bytef *)in, .avail_in = length, .next_out = theirs, .avail_out = sizeof theirs};
    assert(inflateInit2(&s, wbits[format]) == Z_OK);
    int e = inflate(&s, Z_FINISH);
    inflateEnd(&s);
    if (e == Z_BUF_ERROR && !s.avail_out)
        return 0;  // more than this test holds
    outcome_t o = unpack(format, size, data[3] & 1 ? 0 : 1 + data[3] / 2, data[2] & 1 ? 0 : 1 + data[2] / 2, in, length);
    uint32_t common = o.bytes < s.total_out ? o.bytes : s.total_out;
    assert(!memcmp(o.out, theirs, common));
    if (o.result == INFLATE_END)
        assert(e == Z_STREAM_END && o.bytes == s.total_out && o.used == s.total_in);
    else if (size == INFLATE_WINDOW_MAX)
        assert(e != Z_STREAM_END && o.result != INFLATE_E_WINDOW);
    else
        assert(e != Z_STREAM_END || o.result == INFLATE_E_WINDOW);
    free(o.out);
    return 0;
}
#endif
