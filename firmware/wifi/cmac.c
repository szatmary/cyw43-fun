// SPDX-License-Identifier: MIT
#include "cmac.h"
#include "../radio/mac_ccm.h"
#include "wipe.h"

static void twice(uint8_t b[16]) {  // in the field of 2^128 numbers
    uint8_t over = b[0] >> 7;
    for (int i = 0; i < 15; i++)
        b[i] = b[i] << 1 | b[i + 1] >> 7;
    b[15] = b[15] << 1 ^ over * 0x87;
}

void cmac(const uint8_t key[16], const void *head, uint32_t head_bytes, const void *data, uint32_t bytes, uint8_t mac[16]) {
    uint8_t x[16] __attribute__((aligned(4))) = {0}, last[16] __attribute__((aligned(4))) = {0};
    uint32_t all = head_bytes + bytes, full = all && !(all % 16);
    mac_aes_t k;
    mac_aes_key(&k, key);
    mac_aes(&k, last);
    twice(last);
    if (!full)
        twice(last);
    for (uint32_t i = 0; i < all; i++) {
        if (i && !(i % 16))
            mac_aes(&k, x);
        x[i % 16] ^= i < head_bytes ? ((const uint8_t *)head)[i] : ((const uint8_t *)data)[i - head_bytes];
    }
    if (!full)
        x[all % 16] ^= 0x80;
    for (int i = 0; i < 16; i++)
        x[i] ^= last[i];
    mac_aes(&k, x);
    memcpy(mac, x, sizeof x);
    wipe(&k, sizeof k), wipe(last, sizeof last);
}
