// SPDX-License-Identifier: MIT
// Unpacks a program for the chip on the Pico and sends it on in parts, option CYW_FIRMWARE_COMPRESSED. Only for programs that
// the chip has no room to unpack itself; tools/chip_build.py chooses. The decoder is the one of the chip.
#include <stdlib.h>
#include <string.h>
#include "pico/stdlib.h"
#include "private.h"
#define UNPACK_ON_HOST
#include "../../firmware/base/unpack.c"

enum { PART = 128 };  // halfwords

typedef struct {
    probs_t probs;
    uint8_t ring[UNPACK_WINDOW];
    uint8_t packed[256];      // only for an image that comes through read()
    uint16_t part[PART + 1] __attribute__((aligned(4)));  // one more, because an instruction can begin in this part and end in the next one
    uint32_t first, have;     // number of the first halfword in `part`, how many are there
    uint32_t copied;          // bytes that left the ring
    uint32_t left, crc;       // left: packed bytes still to come through read()
    bool failed;
    code_t code;
    const cyw_program_t *program;
    cyw_part_t *write;
} unpack_t;
static unpack_t *u;

static uint32_t crc32(uint32_t v, const void *from, uint32_t bytes) {
    static const uint32_t table[16] = {0x00000000, 0x1db71064, 0x3b6e20c8, 0x26d930ac, 0x76dc4190, 0x6b6b51f4,
                                       0x4db26158, 0x5005713c, 0xedb88320, 0xf00f9344, 0xd6d6a3e8, 0xcb61b38c,
                                       0x9b64c2b0, 0x86d3d2d4, 0xa00ae278, 0xbdbdf21c};
    for (const uint8_t *p = from; bytes--; p++) {
        v = v >> 4 ^ table[(v ^ *p) & 15];
        v = v >> 4 ^ table[(v ^ *p >> 4) & 15];
    }
    return v;
}

static void more_in(void) {
    uint32_t n = u->left < sizeof u->packed ? u->left : sizeof u->packed;
    if (!n)
        return;
    u->left -= n;
    u->failed |= !u->program->read(u->packed, n);
    in = u->packed;
    end = in + n;
}

static void send(uint32_t halfwords) {
    restore_code(&u->code, u->part, u->first, u->first + halfwords, u->program->len / 2);
    u->crc = crc32(u->crc, u->part, halfwords * 2);
    uint16_t next = u->part[PART];
    u->write(u->program, u->first * 2, (uint32_t *)(void *)u->part, halfwords * 2);
    u->part[0] = next;
    u->first += halfwords;
    u->have -= halfwords;
}

static void came_out(uint32_t at) {
    while (at - u->copied >= 2) {
        memcpy(&u->part[u->have++], &u->ring[OUT(u->copied)], 2);
        u->copied += 2;
        if (u->have > PART)
            send(PART);
    }
}

int cyw_unpack(const cyw_program_t *p, cyw_part_t *write) {
    u = malloc(sizeof *u);
    if (!u)
        return CYW_E_NO_MEMORY;
    u->first = u->have = u->copied = 0;
    u->crc = ~0u;
    u->failed = false;
    u->program = p;
    u->write = write;
    const uint8_t *from = p->image;
    uint32_t bytes = p->packed_len;
    u->left = 0;
    if (p->read) {
        u->left = bytes;
        more_in();
        from = in;
        bytes = end - in;
    }
    restore_start(&u->code, bytes ? from[0] : 0);
    bool good = !u->failed && unpack_lzma(from, bytes, u->ring, p->len, &u->probs);
    if (good) {
        came_out(p->len);
        if (u->have)
            send(u->have);
        good = ~crc32(u->crc, p->moved, p->move_count) == p->crc;
    }
    int e = u->failed ? CYW_E_NO_START : good ? CYW_OK : CYW_E_DAMAGED;
    free(u);
    return e;
}
