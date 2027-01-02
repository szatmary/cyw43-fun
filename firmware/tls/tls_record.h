// SPDX-License-Identifier: MIT
// The records of a TLS connection, of our own: plain ones as a handshake begins, those of TLS 1.2 and those of TLS 1.3
// (RFC 5246, 6.2 and RFC 8446, 5), with AES-GCM and ChaCha20-Poly1305 of aead.h. The tag that tells if a record is genuine
// comes last, and a record has up to 16 KB. This reader needs no memory for it: it decrypts in place what has arrived,
// however it is cut, and gives it out at once; but nobody may use it before TLS_SURE.
// Used by ../sockets/tls_tight.c and ../lwip/tls.c.
#pragma once
#include <stdbool.h>
#include "aead.h"

enum {
    TLS_RECORD_MAX = 16384,  // plain text in a record of the other side
    TLS_BEFORE = 13,         // room that tls_seal() needs before and after the text, at most
    TLS_AFTER = 1 + AEAD_TAG,
    TLS_SMALL = 16,          // alerts have 2 bytes, and a request for a new handshake 4
};

enum { TLS_CHANGE = 20, TLS_ALERT = 21, TLS_HANDSHAKE = 22, TLS_DATA = 23 };  // types of records
enum { TLS_CLOSE_NOTIFY = 0, TLS_NO_RENEGOTIATION = 100 };                    // alerts. The others are in hs/fault.h
enum { TLS_THEIRS = 256 };  // an error above it is a fatal alert of the other side. Below: the alert that fits ours

typedef enum {
    TLS_PLAIN,  // no keys yet
    TLS_12,     // the number of the record is in what the tag covers, AES-GCM sends a part of the nonce
    TLS_13,     // the type is the last byte of the text that is not 0, and the header says "data"
} tls_form_t;

typedef struct {  // what we send
    tls_keys_t keys;
    uint8_t form;
} tls_writer_t;

typedef struct {
    tls_keys_t keys;
    uint8_t form;
    bool shaking;      // a handshake goes on: its messages go to the caller, and a ChangeCipherSpec may come
    tls_work_t work;
    uint8_t stage;
    uint8_t have;      // bytes in part
    uint8_t part[16];  // header, explicit nonce or tag, until all of it is there
    uint8_t small[TLS_SMALL];  // the first bytes of the text
    bool raw;          // this record is not encrypted
    uint8_t type;      // after TLS_SURE: of the record
    uint16_t content;  // after TLS_SURE: so many bytes of its text count. What follows is the type and padding of TLS 1.3
    uint16_t last;     // TLS 1.3: where the last byte of the text so far is that is not 0, and 1
    uint8_t inner;     // and that byte
    uint32_t gave;     // bytes of text in the last call
    int error;         // see TLS_THEIRS
} tls_reader_t;

typedef enum {
    TLS_MORE,     // nothing to do
    TLS_TEXT,     // data[] is plain text now, but it may be forged
    TLS_SURE,     // a record is complete and genuine, see type and content. If gave is not 0, data[] is the end of its text
    TLS_GOODBYE,  // close_notify
    TLS_ASKS,     // TLS 1.2, after the handshake: for a new one. Answer with TLS_NO_RENEGOTIATION
    TLS_BROKEN,   // see error. The connection is over, and what came after the last TLS_SURE must be forgotten
} tls_found_t;

// Takes some of the received bytes, *bytes says how many. Not more than `room` bytes of text.
// Keys change between records: after a record that is no data, give no more before its content is used
tls_found_t tls_reader_take(tls_reader_t *r, uint8_t *data, uint32_t *bytes, uint32_t room);

// Bytes until the end of the record in work. 0 = there is none, or its header is not complete
uint32_t tls_reader_left(const tls_reader_t *r);

uint32_t tls_before(const tls_writer_t *w);  // bytes of a record before its text, at most TLS_BEFORE
uint32_t tls_after(const tls_writer_t *w);   // and after it, at most TLS_AFTER

// Makes a record of the text, in place. Returns where it starts; *bytes changes to its length
uint8_t *tls_seal(tls_writer_t *w, int type, uint8_t *text, uint32_t *bytes);

// The same in parts: what stands before the text, each part of the text in place, and what stands after it.
// One record at a time over all connections
void tls_seal_begin(tls_writer_t *w, int type, uint32_t text, uint8_t *before);
void tls_seal_text(const tls_writer_t *w, uint8_t *data, uint32_t n);
void tls_seal_end(const tls_writer_t *w, uint8_t *after);
