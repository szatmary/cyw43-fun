// SPDX-License-Identifier: MIT
// SHA-256, SHA-384 and SHA-512 behind one type, with HMAC (RFC 2104), for protocols in which the other side chooses the
// hash: TLS, certificates. SHA-256 is sha256.h, with the inner function in the chip's ROM; the other two are Monocypher's
// SHA-512, SHA-384 with its other start and cut to 48 bytes (FIPS 180-4, 5.3.4).
#pragma once
#include "monocypher-ed25519.h"
#include "sha256.h"

typedef enum { HASH_SHA256 = 32, HASH_SHA384 = 48, HASH_SHA512 = 64 } hash_t;  // the number is the length of its result
enum { HASH_MOST = 64, HASH_BLOCK_MOST = 128 };

typedef struct {
    hash_t kind;
    union {
        sha256_t small;
        crypto_sha512_ctx big;
    };
} hash_work_t;

void hash_start(hash_work_t *h, hash_t kind);
void hash_add(hash_work_t *h, const void *data, uint32_t bytes);
void hash_end(hash_work_t *h, uint8_t *hash);                  // erases h
void hash_so_far(const hash_work_t *h, uint8_t *hash);         // h can go on
void hash_of(hash_t kind, const void *data, uint32_t bytes, uint8_t *hash);

typedef struct {
    hash_work_t inner;
    uint8_t key[HASH_BLOCK_MOST];
} hash_mac_t;

void hash_mac_start(hash_mac_t *m, hash_t kind, const void *key, uint32_t key_bytes);
void hash_mac_add(hash_mac_t *m, const void *data, uint32_t bytes);
void hash_mac_end(hash_mac_t *m, uint8_t *mac);                // erases m
void hash_mac(hash_t kind, const void *key, uint32_t key_bytes, const void *data, uint32_t bytes, uint8_t *mac);
