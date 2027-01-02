// SPDX-License-Identifier: MIT
// The secrets of TLS 1.3 (RFC 8446, 7.1) and the hash of all messages that they depend on
#pragma once
#include <stdbool.h>
#include "bearssl.h"

enum { HASH_MAX = 48 };

typedef struct {  // both until the server has chosen
    br_sha256_context sha256;
    br_sha384_context sha384;
    const br_hash_class **chosen;  // NULL = not yet
} transcript_t;

void transcript_start(transcript_t *t);
void transcript_add(transcript_t *t, const void *data, uint32_t n);
void transcript_choose(transcript_t *t, const br_hash_class *hash);
void transcript_hash(const transcript_t *t, uint8_t hash[HASH_MAX]);  // of all so far
void transcript_retry(transcript_t *t);  // HelloRetryRequest: only the hash of the first ClientHello counts from here on

typedef struct {
    const br_hash_class *hash;
    bool datagrams;  // DTLS, which has labels of its own (RFC 9147, 5.9)
    uint8_t secret[HASH_MAX];
} schedule_t;

uint32_t hash_bytes(const br_hash_class *hash);

// Each one mixes one more input into the secret: first the PSK, then that of the curve, then nothing. NULL = zeros
void schedule_start(schedule_t *s, const br_hash_class *hash, bool datagrams, const uint8_t *psk);
void schedule_next(schedule_t *s, const uint8_t *input, uint32_t n);
// A secret from the present one, a label and the messages so far
void schedule_derive(const schedule_t *s, const char *label, const transcript_t *t, uint8_t to[HASH_MAX]);

// HKDF-Expand-Label for at most one hash. to may be secret
void expand_label(const br_hash_class *hash, bool datagrams, const uint8_t *secret, const char *label, const uint8_t *context,
                  uint32_t context_bytes, uint8_t *to, uint32_t n);
// What a Finished has to contain. secret: the traffic secret of its sender
void finished_mac(const br_hash_class *hash, bool datagrams, const uint8_t *secret, const transcript_t *t,
                  uint8_t mac[HASH_MAX]);
