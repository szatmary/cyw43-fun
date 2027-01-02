// SPDX-License-Identifier: MIT
#include "spki.h"
#include <string.h>
#include "der.h"

bool spki_key(const uint8_t *der, uint32_t bytes, tls_key_t *k) {
    static const uint8_t rsa[] = {6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1};
    static const uint8_t p256[] = {6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1, 6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7};
    static const uint8_t p384[] = {6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1, 6, 5, 0x2b, 0x81, 4, 0, 0x22};
    const uint8_t *p = der, *limit, *kind, *kind_end, *end;
    if (!der_is(&p, der + bytes, 0x30, &limit) || limit != der + bytes)
        return false;
    kind = p;
    if (!der_is(&kind, limit, 0x30, &kind_end))
        return false;
    p = kind_end;
    if (!der_is(&p, limit, 3, &end) || end != limit || p == end || *p++)  // a BIT STRING of whole bytes
        return false;
    uint32_t n = kind_end - kind;
    *k = (tls_key_t){.n = p, .n_bytes = end - p};
    if (n >= sizeof rsa && !memcmp(kind, rsa, sizeof rsa)) {
        if (!der_is(&p, limit, 0x30, &end) || end != limit || !der_is(&p, limit, 2, &end))
            return false;
        while (p < end && !*p)
            p++;
        *k = (tls_key_t){.kind = KEY_RSA, .n = p, .n_bytes = end - p};
        p = end;
        if (!der_is(&p, limit, 2, &end) || end != limit)
            return false;
        k->e = p;
        k->e_bytes = end - p;
        return k->n_bytes && k->e_bytes;
    }
    k->kind = n == sizeof p256 && !memcmp(kind, p256, n) ? KEY_P256 : n == sizeof p384 && !memcmp(kind, p384, n) ? KEY_P384 : KEY_NONE;
    return k->kind != KEY_NONE;
}

bool spki_signed(const uint8_t *der, uint32_t bytes, bool rsa, hash_t kind, const uint8_t *hash, const uint8_t *signature, uint32_t n) {
    tls_key_t k;
    if (!spki_key(der, bytes, &k) || rsa != (k.kind == KEY_RSA))
        return false;
    return rsa ? key_signed_pkcs1(&k, kind, hash, signature, n) : key_signed_ecdsa(&k, hash, kind, signature, n);
}
