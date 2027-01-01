// SPDX-License-Identifier: MIT
// The records of a TLS 1.2 connection after its handshake, with the keys and ciphers of BearSSL. BearSSL's own reader
// needs memory for a whole record, because the tag that tells if it is genuine comes last. This one decrypts in place
// what has arrived, however it is cut, and gives it out at once; but nobody may use it before TLS_SURE.
// Only AES-GCM and ChaCha20-Poly1305. Used by ../chip/tls.c.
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

typedef union {  // of one direction
    const br_sslrec_out_class *out;
    br_sslrec_gcm_context gcm;
    br_sslrec_chapol_context chapol;
} tls_keys_t;

typedef struct {
    tls_keys_t keys;
    bool gcm;
    uint8_t stage, type;
    uint8_t have;         // bytes in part
    uint8_t part[16];     // header, explicit nonce or tag, until all of it is there
    uint16_t text, done;  // bytes of text in this record, and how many of them are decrypted
    uint8_t nonce[12];
    union {
        struct {
            uint8_t sum[16], block[16];
        } ghash;
        crypto_poly1305_ctx poly;
    };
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

// Takes some of the received bytes, *bytes says how many. Not more than `room` bytes of text
tls_found_t tls_reader_take(tls_reader_t *r, uint8_t *data, uint32_t *bytes, uint32_t room);

// Makes a record of the text, in place. Returns where it starts; *bytes changes to its length
uint8_t *tls_seal(tls_keys_t *k, int type, uint8_t *text, size_t *bytes);
