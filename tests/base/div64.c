// cyw_div64() of firmware/base against the division of the compiler: the edges of each size, and random numbers
#include <stdio.h>
#include <stdlib.h>
#include "../../firmware/base/div64.h"

static uint64_t state = 1;

static uint64_t random64(void) {  // xorshift
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    return state;
}

static void check(uint64_t n, uint32_t by) {
    uint32_t rest;
    uint64_t q = cyw_div64(n, by, &rest);
    if (q != n / by || rest != n % by || cyw_div64(n, by, NULL) != q) {
        printf("FAIL %llu / %u is %llu rest %u\n", (unsigned long long)n, by, (unsigned long long)q, rest);
        exit(1);
    }
}

int main(void) {
    static const uint64_t edges[] = {0, 1, 2, 9, 10, 0x7fffffff, 0x80000000, 0xffffffff, 0x100000000, 0x100000001,
                                     0x1ffffffff, 0x7fffffffffffffff, 0x8000000000000000, 0xfffffffeffffffff,
                                     0xffffffff00000000, 0xffffffffffffffff};
    static const uint32_t by[] = {1, 2, 3, 5, 10, 16, 1000, 625000, 1000000, 748000000, 0x7fffffff, 0x80000000, 0x80000001,
                                  0xfffffffe, 0xffffffff};
    for (unsigned i = 0; i < sizeof edges / sizeof *edges; i++)
        for (unsigned k = 0; k < sizeof by / sizeof *by; k++)
            for (int d = -2; d <= 2; d++)
                check(edges[i] + d, by[k]);
    for (int i = 0; i < 3000000; i++) {
        uint64_t n = random64() >> (random64() & 63);  // all lengths
        uint32_t b = random64() >> (32 + (random64() & 31));
        check(n, b ? b : 1);
    }
    for (uint32_t hz = 2400000000u; hz <= 2500000000u; hz += 12345)  // as cyw_radio_tune_hz() divides
        check((245760000000ull << 16) + hz / 2, hz);
    return 0;
}
