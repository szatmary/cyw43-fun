// SPDX-License-Identifier: MIT
// What a connection with TLS 1.3 keeps of its handshake, and the messages that the server may still send: new keys, and
// tickets for the next connection
#pragma once
#include "fault.h"
#include "schedule.h"

typedef enum { HS_PLAIN, HS_HANDSHAKE, HS_APPLICATION } hs_level_t;  // which keys protect a message

typedef struct {
    // A whole message. It has to be copied, but for a ClientHello: that one stays where it is until the handshake makes
    // the next one or is wiped, so who has to send it again need not keep 1900 bytes twice
    void (*send)(void *to, hs_level_t level, const uint8_t *message, uint32_t bytes);
    // From now on everything of this direction and level has this secret: traffic_keys() makes the keys of it
    void (*secret)(void *to, hs_level_t level, bool ours, uint16_t suite, const uint8_t *secret);
} hs_carrier_t;

enum { AES_128_GCM = 0x1301, AES_256_GCM = 0x1302, CHACHA20_POLY1305 = 0x1303 };  // suites

const br_hash_class *suite_hash(uint16_t suite);
uint32_t suite_key_bytes(uint16_t suite);
// For the records of TLS. QUIC and DTLS have other labels
void traffic_keys(uint16_t suite, const uint8_t *secret, uint8_t key[32], uint8_t iv[12]);

typedef struct {
    const hs_carrier_t *carrier;
    void *to;
    hs_fault_t fault;
    uint16_t suite;
    bool datagrams;                            // DTLS
    uint8_t ours[HASH_MAX], theirs[HASH_MAX];  // traffic secrets
    uint32_t session;                          // see session.h
    uint8_t head[5];                           // of the message in work, and the one byte of KeyUpdate
    uint8_t have;
    uint32_t left;                             // bytes of a ticket that still come
} later_t;

// data ends where its record ends: new keys count from the next record on. now: Unix time
void later_take(later_t *l, uint32_t now, const uint8_t *data, uint32_t n);
// A message has begun and is not complete: no record of another type may come now
bool later_inside(const later_t *l);
