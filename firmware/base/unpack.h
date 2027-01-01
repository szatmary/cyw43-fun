// Packed images: the chip unpacks them itself. In its memory lie, one after the other, the unpacker (firmware/base/unpack.c,
// runs at any address that is a multiple of 4), its job and the packed bytes. tools/pack.py makes them.
#pragma once
#include <stdint.h>

// Any other value of `result` than these: the unpacker never ran
#define UNPACK_RUNS     0x756e7061u  // also if it crashed
#define UNPACK_OK       0x756e7062u
#define UNPACK_BAD_DATA 0x756e7063u
#define UNPACK_BAD_CRC  0x756e7064u

enum {
    UNPACK_RETURN,  // to the caller
    UNPACK_HALT,    // the CPU sleeps, the host starts it again
    UNPACK_START,   // start what was unpacked; halt if it is damaged
};

typedef struct {
    uint32_t result, then;
    uint32_t work;  // address of UNPACK_WORK bytes
    uint32_t packed_bytes;
    uint32_t out, bytes;  // what comes out: the image, then the list of its words to move
    uint32_t moves;       // length of that list, 16 bits each: number of the word. `out` is added to these
    uint32_t crc;         // CRC-32 of everything that comes out
} unpack_job_t;

// LZMA settings that tools/pack.py uses too
enum { UNPACK_LC = 1, UNPACK_LP = 1, UNPACK_PB = 1 };
enum { UNPACK_WORK = 0x2100 };
enum { UNPACK_CODE = 2048 };  // the unpacker at most

// Images that the Pico unpacks, pico/bus/cyw_unpack.c, because the chip has no room: how far back they copy from, a power of 2
enum { UNPACK_WINDOW = 4096 };
