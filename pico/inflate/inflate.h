// SPDX-License-Identifier: MIT
// Unpacks DEFLATE (RFC 1951), alone or in the wrappers of zlib (RFC 1950) and gzip (RFC 1952), whose checksums it compares.
// For bodies of HTTP (../http/http_unpack.c). Input and output come and go in pieces of any size. No heap, no recursion,
// 2.2 KB of state, and a window of the caller. All input may be hostile.
//
//   inflate_start(&z, INFLATE_GZIP, window, sizeof window);
//   for each piece of input, until it is used up:
//       uint32_t used = left, wrote = sizeof mine;
//       int e = inflate_run(&z, in, &used, &wrote);
//       inflate_last(&z, wrote, mine, wrote);
//       e < 0: damaged. INFLATE_END: complete. Else it wants more input, or `wrote` was all the room
//
// The window is where the output is written, around and around, and where copies come from. A stream may copy from up to
// INFLATE_WINDOW_MAX bytes back, and most packers use that. With a smaller window such a stream ends with INFLATE_E_WINDOW
// when it first reaches farther back; everything given out before was right.
#pragma once
#include <stdint.h>

typedef enum { INFLATE_RAW, INFLATE_ZLIB, INFLATE_GZIP } inflate_format_t;

enum {
    INFLATE_MORE,           // all input is used, or the room for output. A stream that ends here is too short
    INFLATE_END,            // complete, and the checksum and the length of the wrapper were right. Input after it is not used
    INFLATE_E_HEADER = -1,  // not the wrapper that was expected, or one with a preset dictionary
    INFLATE_E_BLOCK = -2,   // a block of an unknown kind, or a stored one whose two lengths differ
    INFLATE_E_CODE = -3,    // a set of Huffman codes with too many or too few codes, or a code that stands for nothing
    INFLATE_E_DISTANCE = -4,  // a copy from before the start of the output
    INFLATE_E_WINDOW = -5,  // a copy from farther back than the window
    INFLATE_E_CHECK = -6,   // the checksum or the length at the end is wrong
};

enum { INFLATE_WINDOW_MAX = 32768 };
enum { INFLATE_FAST = 9, INFLATE_FAST_DISTANCE = 6 };  // codes up to so many bits are found in one step, with a table of 2^n

typedef struct {
    uint8_t *window;
    uint32_t size, at;    // `at`: where the next byte goes
    uint32_t history;     // bytes written so far, at most INFLATE_WINDOW_MAX
    uint32_t bytes;       // the same without a limit, modulo 2^32 as gzip counts
    uint32_t check;       // Adler-32 for zlib; CRC-32 before its last inversion for gzip, first of the header
    uint32_t hold;        // bits of the input that are not used yet, the next one lowest
    uint32_t index;       // place in what the state reads
    uint16_t length, distance;  // of a stored block or a copy
    uint16_t lits, dists;       // lengths that a dynamic block gives for each code
    uint8_t bits;         // in `hold`
    uint8_t state, format, part, flags;  // part, flags: of the header of gzip
    uint8_t last;         // block
    uint8_t extra;        // bits that follow a symbol
    uint8_t symbol;       // that waits for them
    uint8_t codes;        // lengths for the code of the lengths
    int8_t error;
    uint16_t lcount[16], lsymbol[288];  // code of literals and lengths: how many codes have each length, and
    uint16_t dcount[16], dsymbol[32];   // the symbols in the order of their codes. Of distances
    uint16_t lfast[1 << INFLATE_FAST], dfast[1 << INFLATE_FAST_DISTANCE];  // symbol << 4 | bits for the next bits of the input
    uint8_t lengths[288 + 32];
} inflate_t;

// size: of the window, at least 1. More than INFLATE_WINDOW_MAX is not used
void inflate_start(inflate_t *z, inflate_format_t format, uint8_t *window, uint32_t size);
// Takes in[0 .. *in_bytes) and writes at most *out_bytes, and never more than the window has. Both become what was used.
// Returns INFLATE_MORE, INFLATE_END or an error, which stays
int inflate_run(inflate_t *z, const uint8_t *in, uint32_t *in_bytes, uint32_t *out_bytes);
// Copies `bytes` of the output out of the window, starting `back` bytes before its end. back <= size
void inflate_last(const inflate_t *z, uint32_t back, uint8_t *to, uint32_t bytes);
