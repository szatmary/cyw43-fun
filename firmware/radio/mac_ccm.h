// SPDX-License-Identifier: MIT
// CCMP, the AES of WPA2, for a frame in memory, with the ROM of the chip. The MAC does it for frames on
// their way, see cyw_ccmp.h, but received ones only if they are for this device.
// A frame that is encrypted: 24 bytes of header, or 26 with the traffic class (QoS), 8 with its number, the content, 8 that
// prove it
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "frame.h"

enum { MAC_HEAD = 24, MAC_NUMBER = 8, MAC_PROOF = 8 };

typedef struct {
    uint32_t schedule[60], rounds;
} mac_aes_t;

#ifdef MAC_AES_OF_TEST  // tests/ccmp_native.py runs this on a PC
void mac_aes_key(mac_aes_t *k, const uint8_t key[16]);
void mac_aes(const mac_aes_t *k, uint8_t *block);
#else
#include "cyw_chip.h"
#include "rom.h"

static inline void mac_aes_key(mac_aes_t *k, const uint8_t key[16]) {
    k->rounds = CYW_ROM(ROM_AES_KEY_ENCRYPT, (uintptr_t)k->schedule, key, 128);
}

static inline void mac_aes(const mac_aes_t *k, uint8_t *block) {
    CYW_ROM(ROM_AES_ENCRYPT, (uintptr_t)k->schedule, k->rounds, block, block);
}
#endif

// f: header and number are there. Turns `n` bytes of content over, returns if the proof fits.
// Encrypting writes the proof
static inline bool mac_ccm(const mac_aes_t *k, uint8_t *f, uint32_t n, bool encrypt) {
    uint32_t head = wmac_head(f);
    bool qos = head != MAC_HEAD, data = f[0] & 0x08;  // not data: a management frame
    uint8_t mac[16] __attribute__((aligned(4))), a[32] __attribute__((aligned(4))) = {0, qos ? 24 : 22};
    uint8_t nonce[13] = {data ? 0 : 0x10}, stream[16] __attribute__((aligned(4))), *p = f + head + MAC_NUMBER;
    memcpy(nonce + 1, f + 10, 6);
    static const uint8_t order[6] = {7, 6, 5, 4, 1, 0};
    for (int i = 0; i < 6; i++)
        nonce[7 + i] = f[head + order[i]];
    mac[0] = 0x59, mac[14] = n >> 8, mac[15] = n;
    a[2] = data ? f[0] & 0x8f : f[0], a[3] = f[1] & (qos ? 0x47 : 0xc7);  // what must not change on the way
    memcpy(a + 4, f + 4, 18);
    a[22] = f[22] & 0x0f;
    if (qos)  // only the traffic class. The bit "several packets" is not proved: such frames are not taken, see join.c
        nonce[0] = a[24] = f[MAC_HEAD] & 0x0f;
    memcpy(mac + 1, nonce, 13);
    mac_aes(k, mac);
    for (int j = 0; j < 32; j++) {
        mac[j & 15] ^= a[j];
        if ((j & 15) == 15)
            mac_aes(k, mac);
    }
    for (uint32_t at = 0, i = 1; at < n; at += 16, i++) {
        uint32_t m = n - at < 16 ? n - at : 16;
        stream[0] = 1, stream[14] = i >> 8, stream[15] = i;
        memcpy(stream + 1, nonce, 13);
        mac_aes(k, stream);
        for (uint32_t j = 0; j < m; j++) {
            uint8_t before = p[at + j];
            p[at + j] ^= stream[j];
            mac[j] ^= encrypt ? before : p[at + j];
        }
        mac_aes(k, mac);
    }
    memset(stream, 0, 16);
    stream[0] = 1;
    memcpy(stream + 1, nonce, 13);
    mac_aes(k, stream);
    uint8_t other = 0;
    for (int j = 0; j < MAC_PROOF; j++) {
        uint8_t v = mac[j] ^ stream[j];
        if (encrypt)
            p[n + j] = v;
        else
            other |= v ^ p[n + j];
    }
    return !other;
}
