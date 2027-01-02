// SPDX-License-Identifier: MIT
#include "aead.h"
#include <string.h>
#include "inner.h"

enum { GCM_BLOCK = 16, CHACHA_BLOCK = 64 };

static uint32_t smaller(uint32_t a, uint32_t b) {
    return a < b ? a : b;
}

// ---- Keys ---------------------------------------------------------------------------------------
// AES-GCM needs 508 bytes more for a key that is ready for use. They are there once, for the direction used last

static struct {
    const tls_keys_t *owner;
    br_aes_big_ctr_keys aes;
    uint32_t times[16][4];  // for GHASH: its key times each polynomial of 4 bits
} ready;

void aead_forget(void) {
    memset(&ready, 0, sizeof ready);
}

// GHASH, 4 bits at a time (Shoup's tables). BearSSL's has no table, so that its time does not depend on what is in a cache.
// This chip has none, and with this one the CPU needs 15 % less for a record
static void make_times(const uint8_t key[GCM_BLOCK]) {
    uint32_t v[4];
    br_range_dec32be(v, 4, key);
    memset(ready.times, 0, sizeof ready.times);
    for (uint32_t i = 8; i; i >>= 1) {
        memcpy(ready.times[i], v, sizeof v);
        uint32_t over = v[3] & 1 ? 0xe1000000 : 0;
        for (int k = 3; k; k--)
            v[k] = v[k] >> 1 | v[k - 1] << 31;
        v[0] = v[0] >> 1 ^ over;
    }
    for (uint32_t i = 2; i < 16; i <<= 1)
        for (uint32_t j = 1; j < i; j++)
            for (int k = 0; k < 4; k++)
                ready.times[i + j][k] = ready.times[i][k] ^ ready.times[j][k];
}

static void add_block(uint32_t sum[4], const uint8_t block[GCM_BLOCK]) {
    static const uint16_t over[16] = {0, 0x1c20, 0x3840, 0x2460, 0x7080, 0x6ca0, 0x48c0, 0x54e0,
                                      0xe100, 0xfd20, 0xd940, 0xc560, 0x9180, 0x8da0, 0xa9c0, 0xb5e0};
    uint32_t a = 0, b = 0, c = 0, d = 0;
    for (int i = 3; i >= 0; i--) {
        uint32_t word = sum[i] ^ br_dec32be(block + 4 * i);
        for (int k = 0; k < 8; k++, word >>= 4) {
            const uint32_t *t = ready.times[word & 15];
            uint32_t rest = over[d & 15];
            d = (d >> 4 | c << 28) ^ t[3];
            c = (c >> 4 | b << 28) ^ t[2];
            b = (b >> 4 | a << 28) ^ t[1];
            a = a >> 4 ^ rest << 16 ^ t[0];
        }
    }
    sum[0] = a, sum[1] = b, sum[2] = c, sum[3] = d;
}

static void make_ready(const tls_keys_t *k) {
    if (ready.owner == k)
        return;
    br_aes_big_ctr_init(&ready.aes, k->key, k->aes_bytes);
    uint8_t key[GCM_BLOCK] = {0};
    br_aes_big_encrypt(ready.aes.num_rounds, ready.aes.skey, key);
    make_times(key);
    ready.owner = k;
}
// ---- Ciphers ------------------------------------------------------------------------------------

static void key_stream(const tls_keys_t *k, tls_work_t *w, uint32_t counter, uint8_t *data, uint32_t n) {
    if (k->aes_bytes) {
        make_ready(k);
        br_aes_big_ctr_run(&ready.aes, w->nonce, counter, data, n);
    } else
        br_chacha20_ct_run(k->key, w->nonce, counter, data, n);
}

static void convert(const tls_keys_t *k, tls_work_t *w, uint8_t *data, uint32_t n) {
    uint32_t block = k->aes_bytes ? GCM_BLOCK : CHACHA_BLOCK, at = w->done % block;
    uint32_t counter = w->done / block + (k->aes_bytes ? 2 : 1);
    if (at) {  // the rest of a block
        uint8_t stream[CHACHA_BLOCK] = {0};
        uint32_t part = smaller(n, block - at);
        key_stream(k, w, counter++, stream, block);
        for (uint32_t i = 0; i < part; i++)
            data[i] ^= stream[at + i];
        data += part;
        n -= part;
    }
    key_stream(k, w, counter, data, n);
}

static void ghash(const tls_keys_t *k, tls_work_t *w, const uint8_t *data, uint32_t n) {  // fills the last block up with zeros
    make_ready(k);
    for (; n >= GCM_BLOCK; n -= GCM_BLOCK, data += GCM_BLOCK)
        add_block(w->ghash.sum, data);
    if (n) {
        uint8_t last[GCM_BLOCK] = {0};
        memcpy(last, data, n);
        add_block(w->ghash.sum, last);
    }
}

static void add_to_tag(const tls_keys_t *k, tls_work_t *w, const uint8_t *data, uint32_t n) {
    if (!k->aes_bytes) {
        crypto_poly1305_update(&w->poly, data, n);
        return;
    }
    uint32_t have = w->done % GCM_BLOCK;
    if (have) {
        uint32_t part = smaller(n, GCM_BLOCK - have);
        memcpy(w->ghash.block + have, data, part);
        if (have + part < GCM_BLOCK)
            return;
        ghash(k, w, w->ghash.block, GCM_BLOCK);
        data += part;
        n -= part;
    }
    uint32_t rest = n % GCM_BLOCK;
    ghash(k, w, data, n - rest);
    memcpy(w->ghash.block, data + n - rest, rest);
}

void aead_begin(const tls_keys_t *k, tls_work_t *w, const uint8_t nonce[12], const uint8_t *aad, uint32_t aad_bytes) {
    static const uint8_t zeros[GCM_BLOCK];
    memcpy(w->nonce, nonce, sizeof w->nonce);
    w->aad = aad_bytes;
    w->done = 0;
    if (k->aes_bytes) {
        memset(w->ghash.sum, 0, sizeof w->ghash.sum);
        ghash(k, w, aad, aad_bytes);
    } else {
        uint8_t key[32] = {0};
        key_stream(k, w, 0, key, sizeof key);
        crypto_poly1305_init(&w->poly, key);
        crypto_poly1305_update(&w->poly, aad, aad_bytes);
        crypto_poly1305_update(&w->poly, zeros, -aad_bytes % GCM_BLOCK);
    }
}

void aead_seal(const tls_keys_t *k, tls_work_t *w, uint8_t *data, uint32_t n) {
    convert(k, w, data, n);
    add_to_tag(k, w, data, n);
    w->done += n;
}

void aead_open(const tls_keys_t *k, tls_work_t *w, uint8_t *data, uint32_t n) {
    add_to_tag(k, w, data, n);
    convert(k, w, data, n);
    w->done += n;
}

void aead_tag(const tls_keys_t *k, tls_work_t *w, uint8_t tag[AEAD_TAG]) {
    uint8_t lengths[16];
    uint32_t rest = w->done % GCM_BLOCK;
    memset(tag, 0, AEAD_TAG);
    if (k->aes_bytes) {
        br_enc64be(lengths, w->aad * 8);
        br_enc64be(lengths + 8, (uint64_t)w->done * 8);
        ghash(k, w, w->ghash.block, rest);
        ghash(k, w, lengths, sizeof lengths);
        key_stream(k, w, 1, tag, AEAD_TAG);
        for (int i = 0; i < 16; i++)
            tag[i] ^= w->ghash.sum[i / 4] >> (24 - i % 4 * 8);
    } else {
        br_enc64le(lengths, w->aad);
        br_enc64le(lengths + 8, w->done);
        crypto_poly1305_update(&w->poly, tag, rest ? GCM_BLOCK - rest : 0);  // zeros
        crypto_poly1305_update(&w->poly, lengths, sizeof lengths);
        crypto_poly1305_final(&w->poly, tag);
    }
}

void aead_mask(const uint8_t *key, uint32_t aes_bytes, const uint8_t sample[16], uint8_t mask[16]) {
    if (aes_bytes) {
        br_aes_big_ctr_keys aes;
        br_aes_big_ctr_init(&aes, key, aes_bytes);
        memcpy(mask, sample, 16);
        br_aes_big_encrypt(aes.num_rounds, aes.skey, mask);
        crypto_wipe(&aes, sizeof aes);
    } else {
        memset(mask, 0, 16);
        br_chacha20_ct_run(key, sample + 4, br_dec32le(sample), mask, 16);
    }
}

// TLS 1.2: the number of the record, its type and the length of its text are in the tag. AES-GCM has the number in front of
