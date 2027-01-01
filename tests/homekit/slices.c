// SPDX-License-Identifier: MIT
// X25519 and Ed25519 in slices against Monocypher's functions in one piece: slices <seed>.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "crypto_slices.h"
#include "monocypher-ed25519.h"
#include "monocypher.h"

static crypto_slices_t s;

static void must(bool good, const char *what) {
    if (!good) {
        fprintf(stderr, "%s\n", what);
        exit(1);
    }
}

static int run(void) {
    int n = 1;
    while (!crypto_slices_step(&s))
        n++;
    return n;
}

static void fill(uint8_t *to, int bytes) {
    for (int i = 0; i < bytes; i++)
        to[i] = rand() >> 7;
}

static bool same_check(const uint8_t sign[64], const uint8_t public[32], const uint8_t *m,
                       int bytes) {
    bool good = !crypto_ed25519_check(sign, public, m, bytes);
    crypto_slices_check(&s, sign, public, m, bytes);
    run();
    must(s.good == good, "check");
    return good;
}

// The signature with S + L, which means the same but must be refused
static void add_order(uint8_t sign[64]) {
    static const uint8_t order[32] = {
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7,
        0xa2, 0xde, 0xf9, 0xde, 0x14, 0,    0,    0,    0,    0,    0,
        0,    0,    0,    0,    0,    0,    0,    0,    0,    0x10,
    };
    for (int i = 0, carry = 0; i < 32; i++) {
        carry += sign[32 + i] + order[i];
        sign[32 + i] = carry;
        carry >>= 8;
    }
}

int main(int count, char **arguments) {
    srand(count > 1 ? atoi(arguments[1]) : 1);
    int slices[3] = {0};
    for (int k = 0; k < 2000; k++) {
        uint8_t a[32], b[32], x[32], key[64], public[32], m[100], sign[64], sign2[64];
        int bytes = k % 101;
        fill(a, 32);
        fill(b, 32);
        fill(m, 100);
        if (k < 8)
            memset(b, k & 1 ? 255 : k, 32);
        crypto_x25519(x, a, b);
        crypto_slices_x25519(&s, a, b);
        slices[0] = run();
        must(!memcmp(x, s.result, 32), "x25519");
        crypto_ed25519_key_pair(key, public, a);
        crypto_ed25519_sign(sign, key, m, bytes);
        crypto_slices_sign(&s, key, m, bytes);
        slices[1] = run();
        must(!memcmp(sign, s.result, 64), "sign");
        must(same_check(sign, public, m, bytes), "a good signature");
        crypto_slices_check(&s, sign, public, m, bytes);
        slices[2] = run();
        for (int place = 0; place < 64; place += 32) {  // one wrong bit
            memcpy(sign2, sign, 64);
            sign2[place + rand() % 32] ^= 1 << rand() % 8;
            must(!same_check(sign2, public, m, bytes), "a wrong signature");
        }
        public[rand() % 32] ^= 1 << rand() % 8;
        must(!same_check(sign, public, m, bytes), "a wrong key");
        public[0] = 1;  // points of small order and other special keys
        memset(public + 1, 0, 31);
        same_check(sign, public, m, bytes);
        memcpy(public, key + 32, 32);
        add_order(sign);
        must(!same_check(sign, public, m, bytes), "S + L");
    }
    printf("slices: %d %d %d, state %zu bytes\n", slices[0], slices[1], slices[2], sizeof s);
}
