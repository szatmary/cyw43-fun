// SPDX-License-Identifier: MIT
// Checks the certificates of a server up to a root that the Pico has, with BearSSL, and lets the program decide. For both
// handshakes: ours uses it through hs/chain.h, BearSSL's through certificates_begin(). There is only one checker, so only
// one handshake at a time.
#pragma once
#include <stdbool.h>
#include "bearssl.h"
#include "hs/fault.h"

enum {
    TLS_ROOTS = 2,        // different roots that one handshake may ask for
    TLS_SESSIONS = 2,     // of the last servers, to go on with
    TLS_KEY_BYTES = 552,  // a public key, RSA with 4096 bits has 550
    TLS_SESSION_S = 24 * 3600,  // the most that RFC 5246 suggests, F.1.4
};

typedef struct {
    char name[128];
    uint16_t port;
    bool datagrams;  // DTLS. Its sessions are not those of TLS
    uint32_t trust;  // which set of roots
    bool decides;    // the program does, see tls_decide_t. Here only kept for the caller, as the next one
    uint8_t socket;
} tls_peer_t;

// Puts the public key (SubjectPublicKeyInfo in DER) of a root into key, by the SHA-256 of its DER name. index 1,
// 2 ... = the next one with the same name. Returns its length, 0 = none. Called in the middle of the handshake
typedef uint32_t (*tls_find_root_t)(const uint8_t name[32], uint32_t index, uint8_t key[TLS_KEY_BYTES]);

// The program decides about a server, by the SHA-256 of its public key (SubjectPublicKeyInfo in DER). fault: of our own check.
// That stops at the first one, so others can hide behind it, but not behind HS_DATE: that one comes only if all else was
// right. True = go on. The server still has to prove that it has this key.
// Called in the middle of the handshake, and before it for an old session: then false only means that it is not used
typedef bool (*tls_decide_t)(const uint8_t key_hash[32], hs_error_t fault);

// What came out. Kept with a session, as its next connection sees no certificate
typedef struct {
    uint32_t until;        // Unix time: a session may be used. TLS_SESSION_S at most, and not after the first of them has ended
    bool known;            // the next one
    uint8_t key_hash[32];  // for tls_decide_t
    hs_error_t fault;      // of our own check, also if decide() has allowed it
} verdict_t;

// For BearSSL's handshake: a checker for the next chain, and how it checks signatures. decide: NULL = only our own check
// counts. now: Unix time
const br_x509_class **certificates_begin(tls_find_root_t find, tls_decide_t decide, uint32_t now);
const verdict_t *certificates_verdict(void);  // after the end of the chain
uint32_t certificates_rsa(const unsigned char *x, size_t xl, const unsigned char *oid, size_t hash_len, const br_rsa_public_key *k,
                          unsigned char *hash);
uint32_t certificates_ecdsa(const br_ec_impl *unused, const void *hash, size_t hash_len, const br_ec_public_key *k, const void *signature,
                            size_t n);

// Whether an old session may be used. One that decide() has allowed against our own check never is without decide()
bool verdict_holds(const verdict_t *v, tls_decide_t decide, uint32_t now);
bool same_peer(const tls_peer_t *a, const tls_peer_t *b);

extern const br_hash_class *const certificate_hashes[3];  // from br_sha256_ID on
