// SPDX-License-Identifier: MIT
// AES-GCM and ChaCha20-Poly1305 for records of any kind: TLS 1.2 in tls_record.c, DTLS 1.3 in dtls/dtls_record.c. The text
// is converted in place and in any pieces, so a record never needs memory of its own.
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "monocypher.h"

enum { AEAD_TAG = 16 };

typedef struct {  // of one direction. All that a connection needs while nothing moves
    uint64_t number;  // of the next record
    uint8_t key[32], iv[12];
    uint8_t aes_bytes;  // 16 or 32 = AES-GCM with such a key, 0 = ChaCha20
} tls_keys_t;

typedef struct {  // a record in work
    uint16_t text, done;  // bytes of text, and how many of them are through
    uint8_t type;         // for the caller
    uint8_t aad;          // bytes that are in the tag and not in the text
    uint8_t nonce[12];
    union {
        struct {
            uint32_t sum[4];
            uint8_t block[16];
        } ghash;
        crypto_poly1305_ctx poly;
    };
} tls_work_t;

// Only key and aes_bytes of k count here. A nonce, and bytes that go into the tag only; then the text; then the tag, which a
// reader has to compare with the one that came. One key is ready for use at a time, see "Memory" in docs/own-firmware.md
void aead_begin(const tls_keys_t *k, tls_work_t *w, const uint8_t nonce[12], const uint8_t *aad, uint32_t aad_bytes);
void aead_seal(const tls_keys_t *k, tls_work_t *w, uint8_t *data, uint32_t n);
void aead_open(const tls_keys_t *k, tls_work_t *w, uint8_t *data, uint32_t n);
void aead_tag(const tls_keys_t *k, tls_work_t *w, uint8_t tag[AEAD_TAG]);
// After a key has changed in its place, and when a connection is over: there is a copy of the key used last
void aead_forget(void);
// What hides the number of a record, from 16 bytes of its text (RFC 9147, 4.2.3). aes_bytes 0 = ChaCha20
void aead_mask(const uint8_t *key, uint32_t aes_bytes, const uint8_t sample[16], uint8_t mask[16]);
