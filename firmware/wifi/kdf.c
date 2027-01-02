// SPDX-License-Identifier: MIT
#include "kdf.h"
#include <string.h>
#include "../crypto/sha256.h"
#include "wipe.h"

void kdf(const uint8_t key[32], const char *label, const void *context, uint32_t context_bytes, uint8_t *to, uint32_t bytes) {
    uint8_t out[32], bits[2] = {bytes * 8, bytes >> 5};
    for (uint32_t i = 1; bytes; i++) {
        uint8_t number[2] = {i, i >> 8};
        uint32_t n = bytes < sizeof out ? bytes : sizeof out;
        sha256_mac_t m;
        sha256_mac_start(&m, key);
        sha256_mac_add(&m, number, sizeof number);
        sha256_mac_add(&m, label, strlen(label));
        sha256_mac_add(&m, context, context_bytes);
        sha256_mac_add(&m, bits, sizeof bits);
        sha256_mac_end(&m, out);
        memcpy(to, out, n);
        to += n, bytes -= n;
    }
    wipe(out, sizeof out);
}
