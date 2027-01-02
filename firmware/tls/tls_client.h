// SPDX-License-Identifier: MIT
// TLS 1.2 client on BearSSL and micro-ecc for the chip: ECDHE only, and certificates are checked up to a root
// that the Pico has. Used by ../lwip/tls.c and tls_tight.c. In this order for each connection:
//
//   tls_client_setup()    all algorithms and the buffers
//   br_ssl_engine_inject_entropy()
//   tls_client_begin()    the first message, with an old session if there is one
//   tls_client_remember() after the handshake
//
// There is only one checker, so from tls_client_begin() to the end of the handshake no other connection may
// do one. The program defines tls_pause().
#pragma once
#include <stdbool.h>
#include "bearssl.h"

enum {
    TLS_ROOTS = 2,        // different roots that one handshake may ask for
    TLS_SESSIONS = 2,     // of the last servers, to go on with
    TLS_KEY_BYTES = 552,  // a public key, RSA with 4096 bits has 550
    TLS_SESSION_S = 24 * 3600,  // the most that RFC 5246 suggests, F.1.4
};

// Puts the public key (SubjectPublicKeyInfo in DER) of a root into key, by the SHA-256 of its DER name. index 1,
// 2 ... = the next one with the same name. Returns its length, 0 = none. Called in the middle of the handshake
typedef uint32_t (*tls_find_root_t)(const uint8_t name[32], uint32_t index, uint8_t key[TLS_KEY_BYTES]);

// The program decides about a server, by the SHA-256 of its public key (SubjectPublicKeyInfo in DER). fault: BR_ERR_... of our
// own check, 0 = none. BearSSL stops at the first one, so others can hide behind it, but not behind BR_ERR_X509_EXPIRED: that
// one comes only if all else was right. True = go on. The server still has to prove that it has this key.
// Called in the middle of the handshake, and before it for an old session: then false only means that it is not used
typedef bool (*tls_decide_t)(const uint8_t key_hash[32], int fault);

// Called between the parts of a long computation, for programs that have something else to do
void tls_pause(void);

extern br_x509_minimal_context tls_checker;

void tls_client_setup(br_ssl_client_context *c, void *in, size_t in_bytes, void *out, size_t out_bytes);

// The last sessions, to go on with an old one: much faster. Only with the same server and roots. Certificates are not
// checked again then, so a session is used for TLS_SESSION_S at most and not after the first of them has ended. One that
// decide() has allowed against our own check is never used without decide()
typedef struct {
    char name[128];
    uint16_t port;
    uint32_t trust;  // which set of roots
    bool decides;    // the program does, see tls_decide_t. Here only kept for the caller, as the next one
    uint8_t socket;
} tls_peer_t;
// decide: NULL = only our own check counts. now: Unix time
void tls_client_begin(br_ssl_client_context *c, const tls_peer_t *peer, tls_find_root_t find, tls_decide_t decide,
                      uint32_t now);
void tls_client_remember(const br_ssl_client_context *c, const tls_peer_t *peer);
