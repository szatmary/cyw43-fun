// SPDX-License-Identifier: MIT
#include "dtls_record.h"
#include <string.h>
#include "../hs/later.h"

enum {
    FIXED = 0x20, FIXED_MASK = 0xe0,  // the first byte: 001, then these
    HAS_ID = 0x10,      // of the connection. We never agree on one
    LONG_NUMBER = 0x08, // 16 bits of it and not 8
    HAS_LENGTH = 0x04,
    EPOCH_MASK = 0x03,
    SAMPLE = 16,        // bytes of the text that the mask of the number is made of
    WINDOW = 64,
};

void dtls_keys(dtls_keys_t *k, uint16_t epoch, uint16_t suite, const uint8_t *secret) {
    const br_hash_class *hash = suite_hash(suite);
    memset(k, 0, sizeof *k);
    k->epoch = epoch;
    k->k.aes_bytes = suite == CHACHA20_POLY1305 ? 0 : suite_key_bytes(suite);
    expand_label(hash, true, secret, "key", NULL, 0, k->k.key, suite_key_bytes(suite));
    expand_label(hash, true, secret, "iv", NULL, 0, k->k.iv, sizeof k->k.iv);
    expand_label(hash, true, secret, "sn", NULL, 0, k->sn, suite_key_bytes(suite));
    aead_forget();  // k may have had another key
}

// The IV with the number of the record mixed into its end, without the epoch, as OpenSSL does it: each epoch has an IV of
// its own. And the header as it is without the mask
static void begin(const dtls_keys_t *k, tls_work_t *w, uint64_t number, const uint8_t *head, uint32_t head_bytes) {
    uint8_t nonce[12];
    memcpy(nonce, k->k.iv, sizeof nonce);
    for (int i = 0; i < 8; i++)
        nonce[11 - i] ^= number >> (8 * i);
    aead_begin(&k->k, w, nonce, head, head_bytes);
}

static void mask_number(const dtls_keys_t *k, const uint8_t *sample, uint8_t *number, uint32_t bytes) {
    uint8_t mask[SAMPLE];
    aead_mask(k->sn, k->k.aes_bytes, sample, mask);
    for (uint32_t i = 0; i < bytes; i++)
        number[i] ^= mask[i];
}

uint64_t dtls_seal(dtls_keys_t *k, int type, uint8_t *text, uint32_t bytes) {
    tls_work_t w;
    uint8_t *head = text - DTLS_BEFORE;
    uint64_t number = k->k.number++;
    uint32_t after = bytes + DTLS_AFTER;
    head[0] = FIXED | LONG_NUMBER | HAS_LENGTH | (k->epoch & EPOCH_MASK);
    head[1] = number >> 8, head[2] = number;
    head[3] = after >> 8, head[4] = after;
    text[bytes] = type;
    begin(k, &w, number, head, DTLS_BEFORE);
    aead_seal(&k->k, &w, text, bytes + 1);
    aead_tag(&k->k, &w, text + bytes + 1);
    mask_number(k, text, head + 1, 2);
    return number;
}

// The whole number from its last bits: the one nearest to the next that we expect (RFC 9147, 4.2.2)
static uint64_t whole_number(uint64_t expected, uint32_t low, uint32_t bits) {
    uint64_t span = 1ull << bits, number = (expected & ~(span - 1)) | low;
    if (number + span / 2 < expected)
        return number + span;
    if (number > expected + span / 2 && number >= span)
        return number - span;
    return number;
}

static bool came_before(const dtls_keys_t *k, uint64_t number) {
    uint64_t back = k->k.number - 1 - number;
    return number < k->k.number && (back >= WINDOW || k->window >> back & 1);
}

static void note(dtls_keys_t *k, uint64_t number) {
    if (number < k->k.number) {
        k->window |= 1ull << (k->k.number - 1 - number);
        return;
    }
    uint64_t step = number + 1 - k->k.number;
    k->window = step < WINDOW ? k->window << step | 1 : 1;
    k->k.number = number + 1;
}

uint32_t dtls_open(dtls_keys_t *k, uint8_t *data, uint32_t bytes, dtls_record_t *r) {
    r->type = 0;
    if (!bytes || (data[0] & FIXED_MASK) != FIXED || data[0] & HAS_ID)
        return 0;
    uint32_t number_bytes = data[0] & LONG_NUMBER ? 2 : 1, head = 1 + number_bytes + (data[0] & HAS_LENGTH ? 2 : 0);
    if (bytes < head)
        return 0;
    uint32_t after = data[0] & HAS_LENGTH ? data[head - 2] << 8 | data[head - 1] : bytes - head;
    if (after > bytes - head)
        return 0;
    uint32_t all = head + after;
    uint8_t *text = data + head;
    if (!k->epoch || (data[0] & EPOCH_MASK) != (k->epoch & EPOCH_MASK) || after < DTLS_AFTER)
        return all;
    mask_number(k, text, data + 1, number_bytes);
    uint32_t low = number_bytes == 2 ? data[1] << 8 | data[2] : data[1];
    uint64_t number = whole_number(k->k.number, low, 8 * number_bytes);
    if (came_before(k, number))
        return all;
    tls_work_t w;
    uint8_t tag[AEAD_TAG];
    uint32_t n = after - AEAD_TAG, different = 0;
    begin(k, &w, number, data, head);
    aead_open(&k->k, &w, text, n);
    aead_tag(&k->k, &w, tag);
    for (int i = 0; i < AEAD_TAG; i++)  // the time must not tell where
        different |= tag[i] ^ text[n + i];
    if (different)
        return all;
    note(k, number);
    while (n && !text[n - 1])  // zeros that hide the length, then the type
        n--;
    if (n)
        *r = (dtls_record_t){text[n - 1], text, n - 1, number};
    return all;
}
