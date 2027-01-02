// SPDX-License-Identifier: MIT
// The records of DTLS 1.3 (RFC 9147, 4) that are encrypted: a header of 5 bytes with a part of the number of the record,
// which is hidden too, the text with its type behind it, and the tag. Sealed and opened in place.
#pragma once
#include "../aead.h"

enum {
    DTLS_BEFORE = 5,              // room that dtls_seal() needs before and after the text
    DTLS_AFTER = 1 + AEAD_TAG,
    DTLS_AROUND = DTLS_BEFORE + DTLS_AFTER,
};

enum { DTLS_ALERT = 21, DTLS_HANDSHAKE = 22, DTLS_DATA = 23, DTLS_ACK = 26 };  // types of records

typedef struct {  // the keys of one direction in one epoch
    tls_keys_t k;     // number: of the next record to send, or one more than the highest that came
    uint8_t sn[32];   // hides the numbers
    uint16_t epoch;   // 0 = there are no keys yet
    uint64_t window;  // of the last 64 numbers before k.number: bit 0 = the highest one came. Against replays
} dtls_keys_t;

// From a traffic secret of the handshake
void dtls_keys(dtls_keys_t *k, uint16_t epoch, uint16_t suite, const uint8_t *secret);

// Makes a record of the text: it begins DTLS_BEFORE bytes before it and is DTLS_AROUND longer. Returns its number
uint64_t dtls_seal(dtls_keys_t *k, int type, uint8_t *text, uint32_t bytes);

typedef struct {
    uint8_t type;  // 0 = forget it: not for these keys, not genuine, or it came before
    uint8_t *text;
    uint32_t bytes;
    uint64_t number;
} dtls_record_t;

// The record at the begin of these bytes of a datagram. Returns its length, 0 = there is none, and none can follow
uint32_t dtls_open(dtls_keys_t *k, uint8_t *data, uint32_t bytes, dtls_record_t *r);
