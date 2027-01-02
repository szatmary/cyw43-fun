// For tests/sae_native.py: sae_curve.c with its inner parts, and what the chip has in other files
#include "../firmware/wifi/sae_curve.c"

uint32_t multiplications;
int (*random_of_test)(uint8_t *to, unsigned bytes);

void side_pause(void) {  // ecc.c calls it after each multiplication
    multiplications++;
}

int sae_random(uint8_t *to, unsigned bytes) {
    return random_of_test(to, bytes);
}

void test_map(const uint8_t u[SAE_NUMBER], uint8_t to[SAE_POINT]) {
    number_t n;
    point_t p;
    uECC_vli_bytesToNative(n, u, SAE_NUMBER);
    map(p, n);
    out(to, p);
}
