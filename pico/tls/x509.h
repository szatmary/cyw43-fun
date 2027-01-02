// SPDX-License-Identifier: MIT
// Checks the certificates of a server (X.509, RFC 5280) as they arrive, in pieces of any size: none is kept as a whole. The
// first one is the server's, each next one has signed the one before, and one of them must be signed by a root of the table.
//
//   x509_begin(&c, "example.com", now, roots, count, is_signed);
//   for each certificate: x509_certificate(&c, bytes);  x509_bytes(&c, piece, n) ...;  x509_certificate_end(&c);
//   fault = x509_end(&c);
//
// What is checked: the signatures (RSA with PKCS #1 v1.5 and ECDSA, with SHA-256, SHA-384 or SHA-512), the dates, the name of
// the server among the DNS names of its certificate (subjectAltName; "*." stands for one label), that each signer is an
// authority that may sign certificates and as many below it (basicConstraints, keyUsage), that the server's key may sign and
// is for servers (keyUsage, extKeyUsage), and the DNS names that an authority is limited to (nameConstraints). A critical
// extension that is not known is a fault. Not checked: whether a certificate was revoked, limits of other kinds of names,
// policies. A certificate whose subject is not the issuer of the one before is passed over.
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "../../firmware/crypto/hash.h"
#include "../../firmware/tls/der.h"
#include "tls_root.h"

typedef enum {
    X509_FINE,
    X509_DAMAGED,  // malformed, a wrong signature, a signer that may not sign, or something that we do not know
    X509_NAME,     // for another name
    X509_TRUST,    // no root of the table has signed
    X509_DATE,     // too old or not valid yet. Only if all else is right
} x509_fault_t;

// Whether the key (SubjectPublicKeyInfo in DER) has signed the hash: firmware/tls/spki.h has one
typedef bool (*x509_signed_t)(const uint8_t *key, uint32_t key_bytes, bool rsa, hash_t kind, const uint8_t *hash, const uint8_t *signature,
                              uint32_t n);

enum { X509_KEY_BYTES = 552, X509_SIGNATURE_BYTES = 512, X509_DEPTH = 16, X509_HEAD_BYTES = 80 };

typedef struct {  // what the next certificate has to sign, or a root
    uint8_t issuer[32];  // SHA-256 of the name in DER
    uint8_t hash[HASH_MOST];  // of what is signed
    uint8_t kind;  // hash_t, 0 = none
    bool rsa;
    uint16_t signature_bytes;  // in x509_t.signature
} x509_signed_part_t;

typedef struct {
    // For the program, after x509_end()
    uint8_t key_hash[32];  // SHA-256 of the server's key (SubjectPublicKeyInfo)
    bool key_known;        // there is one, of a kind that we can use
    uint32_t until;        // Unix time: the first end of a certificate of the chain

    const char *name;
    uint32_t now;
    const tls_root_t *roots;
    uint32_t root_count;
    x509_signed_t is_signed;
    uint32_t count;  // certificates of the chain so far
    bool trusted, late;
    uint8_t fault;
    x509_signed_part_t below;  // the last certificate of the chain
    uint8_t signature[X509_SIGNATURE_BYTES];  // of `below`, then of this one

    // This certificate
    struct {
        x509_signed_part_t part;
        uint8_t algorithm[16], algorithm_bytes;
        uint8_t fault;
        bool stray;  // not the issuer of the one below
        bool late, authority, has_path, has_usage, has_purposes, serves, named, limited;
        uint8_t path, usage, seen;
        uint32_t until;
    } now_in;
    uint32_t size, at;               // bytes of it, and how many have come
    uint32_t ends[X509_DEPTH];       // of the elements that are open, as `at`
    uint8_t after[X509_DEPTH], levels[X509_DEPTH], depth;
    uint8_t place, how, head_bytes, kept_head, kind, inside, area;
    bool hashing, critical, allowed_some, allowed;
    uint8_t head[DER_HEAD];
    uint32_t left, kept;             // of the content of the element in work
    uint16_t start_bytes;
    uint8_t start[X509_HEAD_BYTES];  // of what is signed, until its hash is known
    hash_work_t hash;
    sha256_t name_hash;
    uint8_t buffer[X509_KEY_BYTES];  // one element, with its head
} x509_t;

void x509_begin(x509_t *c, const char *name, uint32_t now, const tls_root_t *roots, uint32_t count, x509_signed_t is_signed);
void x509_certificate(x509_t *c, uint32_t bytes);  // the next one
void x509_bytes(x509_t *c, const uint8_t *data, uint32_t n);
void x509_certificate_end(x509_t *c);
x509_fault_t x509_end(x509_t *c);  // the first fault
