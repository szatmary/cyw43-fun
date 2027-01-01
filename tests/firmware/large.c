// A large program for tests/firmware.py. ROOM, the bytes of its variables, decides whether the chip has room to unpack it
#include "cyw_chip.h"

enum { NUMBERS = 20 << 10, POINTERS = 1 << 10 };
// Like random numbers of 19 bits, which pack about as well as code
#define MIX(x)  ((x) ^ (x) >> 15)
#define N(i)    (MIX((i) * 2654435761u) * 2246822507u >> 13)
#define N4(i)   N(i), N((i) + 1), N((i) + 2), N((i) + 3)
#define N16(i)  N4(i), N4((i) + 4), N4((i) + 8), N4((i) + 12)
#define N64(i)  N16(i), N16((i) + 16), N16((i) + 32), N16((i) + 48)
#define N256(i) N64(i), N64((i) + 64), N64((i) + 128), N64((i) + 192)
#define N1K(i)  N256(i), N256((i) + 256), N256((i) + 512), N256((i) + 768)
#define N4K(i)  N1K(i), N1K((i) + 1024), N1K((i) + 2048), N1K((i) + 3072)
static const volatile uint32_t numbers[NUMBERS] = {
    N4K(0u), N4K(4096u), N4K(8192u), N4K(12288u), N4K(16384u),
};

// Words that change with the place of the program
#define P(i)    &numbers[(i) * 19]
#define P4(i)   P(i), P((i) + 1), P((i) + 2), P((i) + 3)
#define P16(i)  P4(i), P4((i) + 4), P4((i) + 8), P4((i) + 12)
#define P64(i)  P16(i), P16((i) + 16), P16((i) + 32), P16((i) + 48)
#define P256(i) P64(i), P64((i) + 64), P64((i) + 128), P64((i) + 192)
static const volatile uint32_t *const volatile pointers[POINTERS] = {P256(0), P256(256), P256(512), P256(768)};

CYW_SHARED(uint8_t, room[ROOM]);

uint32_t cyw_command(uint32_t command, const uint32_t arg[4]) {  // -> how much is wrong
    uint32_t wrong = 0;
    for (uint32_t i = 0; i < NUMBERS; i++)
        wrong += numbers[i] != N(i);
    for (uint32_t i = 0; i < POINTERS; i++)
        wrong += pointers[i] != P(i);
    for (uint32_t i = 0; i < ROOM; i++)
        wrong += room[i] != 0;
    return wrong;
}
