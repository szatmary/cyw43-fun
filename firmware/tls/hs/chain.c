// SPDX-License-Identifier: MIT
#include "chain.h"
#include <string.h>
#include "../rsa.h"
#include "inner.h"

static br_ssl_client_context client;  // tls_client_check() puts its checker in here. Nothing else of it is used

static uint32_t until;
static br_x509_time_check check_dates;  // that of tls_client.c

static const br_x509_class **checker(void) {
    return client.eng.x509ctx;
}

static int note_dates(void *arg, uint32_t from_day, uint32_t from_second, uint32_t to_day, uint32_t to_second) {
    uint32_t days = to_day - 719528;  // BearSSL counts them from the year 0
    if (to_day >= 719528 && days <= until / 86400 && days * 86400 + to_second < until)
        until = days * 86400 + to_second;
    return check_dates(arg, from_day, from_second, to_day, to_second);
}

void chain_begin(const char *name, tls_find_root_t find, uint32_t now) {
    tls_client_check(&client, find, now);
    until = now + TLS_SESSION_S;
    check_dates = tls_checker.itime;
    br_x509_minimal_set_time_callback(&tls_checker, tls_checker.itime_ctx, note_dates);
    (*checker())->start_chain(checker(), name);
}

void chain_certificate(uint32_t bytes) {
    (*checker())->start_cert(checker(), bytes);
}

void chain_bytes(const uint8_t *data, uint32_t n) {
    (*checker())->append(checker(), data, n);
}

void chain_certificate_end(void) {
    (*checker())->end_cert(checker());
}

static hs_fault_t fault_of(unsigned error) {
    switch (error) {
    case 0: return (hs_fault_t){0, HS_FINE};
    case BR_ERR_X509_EXPIRED: return (hs_fault_t){CERTIFICATE_EXPIRED, HS_DATE};
    case BR_ERR_X509_NOT_TRUSTED: return (hs_fault_t){UNKNOWN_CA, HS_TRUST};
    case BR_ERR_X509_BAD_SERVER_NAME: return (hs_fault_t){BAD_CERTIFICATE, HS_NAME};
    case BR_ERR_X509_UNSUPPORTED:
    case BR_ERR_X509_CRITICAL_EXTENSION: return (hs_fault_t){UNSUPPORTED_CERTIFICATE, HS_DAMAGED};
    default: return (hs_fault_t){BAD_CERTIFICATE, HS_DAMAGED};
    }
}

hs_fault_t chain_end(void) {
    return fault_of((*checker())->end_chain(checker()));
}

uint32_t chain_until(void) {
    return until;
}

// ---- Signature ----------------------------------------------------------------------------------

typedef struct {
    uint16_t scheme;
    uint8_t key, curve;
    const br_hash_class *hash;
} scheme_t;

static const scheme_t schemes[] = {  // the same as in the ClientHello
    {0x0403, BR_KEYTYPE_EC, BR_EC_secp256r1, &br_sha256_vtable},
    {0x0503, BR_KEYTYPE_EC, BR_EC_secp384r1, &br_sha384_vtable},
    {0x0804, BR_KEYTYPE_RSA, 0, &br_sha256_vtable},
    {0x0805, BR_KEYTYPE_RSA, 0, &br_sha384_vtable},
    {0x0806, BR_KEYTYPE_RSA, 0, &br_sha512_vtable},
};

static void signed_hash(const br_hash_class *hash, const transcript_t *t, uint8_t to[64]) {
    static const char context[] = "TLS 1.3, server CertificateVerify";  // with the 0 at its end
    uint8_t spaces[64], sum[HASH_MAX];
    br_hash_compat_context h;
    memset(spaces, ' ', sizeof spaces);
    transcript_hash(t, sum);
    hash->init(&h.vtable);
    hash->update(&h.vtable, spaces, sizeof spaces);
    hash->update(&h.vtable, context, sizeof context);
    hash->update(&h.vtable, sum, hash_bytes(*t->chosen));
    hash->out(&h.vtable, to);
}

static bool pss_good(const br_hash_class *hash, const uint8_t *sum, const br_rsa_public_key *key, const uint8_t *signature,
                     uint32_t n) {
    rsa_t s;
    uint8_t *out = (uint8_t *)s.t;  // not needed any more by then
    return rsa_public(&s, out, signature, n, key) && br_rsa_pss_sig_unpad(hash, hash, sum, hash_bytes(hash), key, out);
}

hs_fault_t chain_signature(uint16_t scheme, const transcript_t *t, const uint8_t *signature, uint32_t n) {
    unsigned usages;
    uint8_t sum[64];
    const br_x509_pkey *key = (*checker())->get_pkey(checker(), &usages);
    for (const scheme_t *s = schemes; s < schemes + sizeof schemes / sizeof *schemes; s++) {
        if (s->scheme != scheme || s->key != key->key_type || (s->curve && s->curve != key->key.ec.curve))
            continue;
        if (!(usages & BR_KEYTYPE_SIGN))
            return (hs_fault_t){UNSUPPORTED_CERTIFICATE, HS_DAMAGED};
        signed_hash(s->hash, t, sum);
        bool good = s->key == BR_KEYTYPE_RSA
                        ? pss_good(s->hash, sum, &key->key.rsa, signature, n)
                        : tls_checker.iecdsa(tls_checker.iec, sum, hash_bytes(s->hash), &key->key.ec, signature, n);
        return good ? (hs_fault_t){0, HS_FINE} : (hs_fault_t){DECRYPT_ERROR, HS_DAMAGED};
    }
    return (hs_fault_t){ILLEGAL_PARAMETER, HS_PROTOCOL};
}
