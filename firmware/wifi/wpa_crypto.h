// What wpa.c needs from the ROM: HMAC-SHA1, and AES backwards
#pragma once
#include <stdint.h>
#include <string.h>

#ifdef WPA_OF_TEST  // tests/wpa_native.py has its own
typedef struct {
    uint8_t key[16];
} back_t;
void hmac(const uint8_t *key, uint32_t n, const uint8_t *p, uint32_t bytes, uint8_t out[20]);
void back_begin(back_t *b, const uint8_t key[16]);
void back(back_t *b, uint8_t block[16]);
#else
#include "cyw_chip.h"
#include "rom.h"
typedef struct {
    uint32_t schedule[60], rounds;
} back_t;

// At most 64 bytes of key
static inline void hmac(const uint8_t *key, uint32_t n, const uint8_t *p, uint32_t bytes, uint8_t out[20]) {
    uint32_t context[26], digest[5];
    uint8_t pad[64];
    for (int outer = 0; outer < 2; outer++) {
        for (uint32_t i = 0; i < sizeof pad; i++)
            pad[i] = (i < n ? key[i] : 0) ^ (outer ? 0x5c : 0x36);
        CYW_ROM(ROM_SHA1_INIT, (uint32_t)context);
        CYW_ROM(ROM_SHA1_UPDATE, (uint32_t)context, (uint32_t)pad, sizeof pad);
        CYW_ROM(ROM_SHA1_UPDATE, (uint32_t)context, outer ? (uint32_t)digest : (uint32_t)p, outer ? sizeof digest : bytes);
        CYW_ROM(ROM_SHA1_FINAL, (uint32_t)context, (uint32_t)digest);
    }
    memcpy(out, digest, sizeof digest);
}

static inline void back_begin(back_t *b, const uint8_t key[16]) {
    b->rounds = CYW_ROM(ROM_AES_KEY_DECRYPT, (uint32_t)b->schedule, (uint32_t)key, 128);
}

static inline void back(back_t *b, uint8_t block[16]) {
    CYW_ROM(ROM_AES_DECRYPT, (uint32_t)b->schedule, b->rounds, (uint32_t)block, (uint32_t)block);
}
#endif
