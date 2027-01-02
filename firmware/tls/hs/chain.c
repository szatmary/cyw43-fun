// SPDX-License-Identifier: MIT
#include "chain.h"
#include <string.h>

typedef struct {
    uint16_t scheme;
    uint8_t key;
    hash_t hash;
} scheme_t;

static const scheme_t schemes[] = {  // the same as in the ClientHello
    {0x0403, KEY_P256, HASH_SHA256}, {0x0503, KEY_P384, HASH_SHA384}, {0x0804, KEY_RSA, HASH_SHA256},
    {0x0805, KEY_RSA, HASH_SHA384},  {0x0806, KEY_RSA, HASH_SHA512},
};

void signed_hash(bool by_server, hash_t hash, const transcript_t *t, uint8_t to[HASH_MOST]) {
    const char *context = by_server ? "TLS 1.3, server CertificateVerify" : "TLS 1.3, client CertificateVerify";
    uint8_t spaces[64], sum[HASH_MAX];
    hash_work_t h;
    memset(spaces, ' ', sizeof spaces);
    transcript_hash(t, sum);
    hash_start(&h, hash);
    hash_add(&h, spaces, sizeof spaces);
    hash_add(&h, context, strlen(context) + 1);  // with the 0 at its end
    hash_add(&h, sum, t->chosen);
    hash_end(&h, to);
}

hs_fault_t chain_signature(uint16_t scheme, const transcript_t *t, const uint8_t *signature, uint32_t n) {
    uint8_t sum[HASH_MOST];
    tls_key_t key = chain_key();
    for (const scheme_t *s = schemes; s < schemes + sizeof schemes / sizeof *schemes; s++) {
        if (s->scheme != scheme || s->key != key.kind)
            continue;
        if (!key.signs)
            return (hs_fault_t){UNSUPPORTED_CERTIFICATE, HS_DAMAGED};
        signed_hash(true, s->hash, t, sum);
        bool good = s->key == KEY_RSA ? key_signed_pss(&key, s->hash, sum, signature, n)
                                      : key_signed_ecdsa(&key, sum, s->hash, signature, n);
        return good ? (hs_fault_t){0, HS_FINE} : (hs_fault_t){DECRYPT_ERROR, HS_DAMAGED};
    }
    return (hs_fault_t){ILLEGAL_PARAMETER, HS_PROTOCOL};
}
