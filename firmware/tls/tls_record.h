// SPDX-License-Identifier: MIT
// The records of a TLS 1.2 connection after its handshake, with the keys and ciphers of BearSSL. BearSSL's own reader
// needs memory for a whole record, because the tag that tells if it is genuine comes last. This one decrypts in place
// what has arrived, however it is cut, and gives it out at once; but nobody may use it before TLS_SURE.
// Only AES-GCM and ChaCha20-Poly1305. Used by ../lwip/tls.c and tls_tight.c.
#pragma once
#include <stdbool.h>
#include "bearssl.h"
#include "monocypher.h"

enum {
    TLS_RECORD_MAX = 16384,  // plain text in a record of the other side
    TLS_BEFORE = 13,         // room that tls_seal() needs before and after the text
    TLS_AFTER = 16,
    TLS_CONTROL_MAX = 16,    // text of a record that is no data. Those after a handshake have 2 or 4 bytes
};

enum { TLS_ALERT = 21, TLS_HANDSHAKE = 22, TLS_DATA = 23 };  // types of records
enum { TLS_CLOSE_NOTIFY = 0, TLS_NO_RENEGOTIATION = 100 };   // alerts

typedef struct {  // of one direction. All that a connection needs while nothing moves
    uint64_t number;  // of the next record
    uint8_t key[32], iv[12];
    uint8_t aes_bytes;  // 16 or 32 = AES-GCM with such a key, 0 = ChaCha20
} tls_keys_t;

typedef struct {  // a record in work
    uint16_t text, done;  // bytes of text, and how many of them are through
    uint8_t type;
    uint8_t nonce[12];
    union {
        struct {
            uint32_t sum[4];
            uint8_t block[16];
        } ghash;
        crypto_poly1305_ctx poly;
    };
} tls_work_t;

typedef struct {
    tls_keys_t keys;
    tls_work_t work;
    uint8_t stage;
    uint8_t have;         // bytes in part
    uint8_t part[16];     // header, explicit nonce or tag, until all of it is there
    uint8_t control[TLS_CONTROL_MAX];
    int error;  // BR_ERR_...
} tls_reader_t;

typedef enum {
    TLS_MORE,     // nothing to do
    TLS_TEXT,     // data[] is plain text now, but it may be forged
    TLS_SURE,     // all text so far is genuine
    TLS_GOODBYE,  // close_notify
    TLS_ASKS,     // for a new handshake. Answer with TLS_NO_RENEGOTIATION
    TLS_BROKEN,   // see error. The connection is over, and what came after the last TLS_SURE must be forgotten
} tls_found_t;

// With BR_SSL_SENDAPP in the state of the engine: both directions have their keys, and nothing waits to be sent
void tls_record_keys(tls_reader_t *reader, tls_keys_t *writer, const br_ssl_engine_context *engine);
void tls_record_forget(void);  // when a connection is over: there is a copy of the keys used last

// Takes some of the received bytes, *bytes says how many. Not more than `room` bytes of text
tls_found_t tls_reader_take(tls_reader_t *r, uint8_t *data, uint32_t *bytes, uint32_t room);

// Bytes until the end of the record in work. 0 = there is none, or its header is not complete
uint32_t tls_reader_left(const tls_reader_t *r);

// Makes a record of the text, in place. Returns where it starts; *bytes changes to its length
uint8_t *tls_seal(tls_keys_t *k, int type, uint8_t *text, size_t *bytes);

// The same in parts: what stands before the text, each part of the text in place, and the tag after it.
// One record at a time over all connections
uint32_t tls_before(const tls_keys_t *k);  // bytes before the text, at most TLS_BEFORE
void tls_seal_begin(tls_keys_t *k, int type, uint32_t text, uint8_t *before);
void tls_seal_text(const tls_keys_t *k, uint8_t *data, uint32_t n);
void tls_seal_end(const tls_keys_t *k, uint8_t tag[TLS_AFTER]);
