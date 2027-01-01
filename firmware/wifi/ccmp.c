#include "ccmp.h"
#include <stdbool.h>
#include <string.h>
#include "tkip.h"

enum { HEAD = 24 };    // of a frame
enum { FORGERIES = 2 };  // with TKIP, then its key is not used any more

#ifdef CYW_NET_BARE
#include "mac_ccm.h"
#include "../radio/mac.h"
typedef mac_aes_t cipher_t;

static void prepare(cipher_t *c, const uint8_t k[16]) {
    mac_aes_key(c, k);
}

static bool open(cipher_t *c, uint8_t *f, uint32_t n) {
    return mac_ccm(c, f, n, false);
}

static void tell_mac(const uint8_t k[16], uint32_t number) {
    key(k, number);
}
#else
#include "mbedtls/ccm.h"
#include "wmac.h"  // made from wmac.c
typedef mbedtls_ccm_context cipher_t;

static void prepare(cipher_t *c, const uint8_t k[16]) {
    mbedtls_ccm_free(c);
    mbedtls_ccm_init(c);
    mbedtls_ccm_setkey(c, MBEDTLS_CIPHER_ID_AES, k, 128);
}

static bool open(cipher_t *c, uint8_t *f, uint32_t n) {
    uint8_t nonce[13], a[22], *p = f + HEAD + CCMP_HEAD;
    static const uint8_t order[6] = {7, 6, 5, 4, 1, 0};
    nonce[0] = 0;
    memcpy(nonce + 1, f + 10, 6);
    for (int i = 0; i < 6; i++)
        nonce[7 + i] = f[HEAD + order[i]];
    a[0] = f[0] & 0x8f, a[1] = (f[1] & 0xc7) | 0x40;  // what must not change on the way though it is not encrypted
    memcpy(a + 2, f + 4, 18);
    a[20] = f[22] & 0x0f, a[21] = 0;
    return !mbedtls_ccm_auth_decrypt(c, n, nonce, 13, a, 22, p, p, p + n, CCMP_PROOF);
}

static void tell_mac(const uint8_t k[16], uint32_t number) {
    cyw_check(wmac_key(k, number));
}
#endif

static struct {
    cipher_t cipher;
    uint8_t key[TKIP_KEY], bytes;
    uint8_t forged;  // frames with TKIP that somebody has changed
    uint64_t last;   // number of the last frame
    bool on;
} keys[CCMP_KEYS];
static uint64_t sent;       // number of our last frame
static uint8_t mac_number;  // of the key the MAC has
uint32_t ccmp_wrong, ccmp_old;

void ccmp_forget(void) {
    for (int i = 0; i < CCMP_KEYS; i++)
        keys[i].on = false;
}

void ccmp_key(uint32_t i, const uint8_t *k, uint32_t bytes, uint64_t last) {
    if (bytes != 16 && (bytes != TKIP_KEY || i == CCMP_PAIR))
        return;
    if (keys[i].on && keys[i].bytes == bytes && !memcmp(keys[i].key, k, bytes))  // the same once more must not start the numbers again
        return;
    if (bytes == 16)
        prepare(&keys[i].cipher, k);
    memcpy(keys[i].key, k, bytes);
    keys[i].bytes = bytes, keys[i].forged = 0, keys[i].last = last, keys[i].on = true;
    if (i == CCMP_PAIR) {
        sent = 0;
        mac_number = mac_number % 255 + 1;
        tell_mac(k, mac_number);
    }
}

uint32_t ccmp_seal(uint8_t *f, uint32_t n) {
    uint8_t *h = f + HEAD;
    sent++;
    f[1] |= 0x40;
    h[0] = sent, h[1] = sent >> 8, h[2] = 0, h[3] = 0x20;
    for (int i = 0; i < 4; i++)
        h[4 + i] = sent >> (16 + 8 * i);
    memset(h + CCMP_HEAD + n, 0, CCMP_PROOF);
    return HEAD + CCMP_HEAD + n + CCMP_PROOF;
}

int ccmp_open(uint8_t *f, uint32_t bytes, uint32_t opened) {
    uint8_t *h = f + HEAD;
    if (bytes < HEAD + CCMP_HEAD || !(h[3] & 0x20))
        return -1;
    if (opened && opened != mac_number)  // it waited while the key was changed
        return -1;
    uint32_t i = f[4] & 1 ? CCMP_GROUP + (h[3] >> 6) : CCMP_PAIR;
    bool tkip = keys[i].bytes == TKIP_KEY;
    int n = bytes - HEAD - CCMP_HEAD - (tkip ? TKIP_PROOF : CCMP_PROOF);
    uint64_t number = (tkip ? h[2] | h[0] << 8 : h[0] | h[1] << 8) | (uint64_t)(h[4] | h[5] << 8 | h[6] << 16 | (uint32_t)h[7] << 24) << 16;
    if (!keys[i].on || n < 0)
        return -1;
    if (number <= keys[i].last) {
        ccmp_old++;
        return -1;
    }
    if (tkip) {
        tkip_t t = tkip_open(keys[i].key, f, n);
        // Nobody can make such a frame by chance, so somebody tries to find the key for it
        if (t == TKIP_FORGED && ++keys[i].forged == FORGERIES)
            keys[i].on = false;
        opened = t == TKIP_OK;
    }
    if (!opened && (tkip || !open(&keys[i].cipher, f, n))) {
        ccmp_wrong++;
        return -1;
    }
    keys[i].last = number;
    return n;
}
