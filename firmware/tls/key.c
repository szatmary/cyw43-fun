// SPDX-License-Identifier: MIT
#include "key.h"
#include <string.h>
#include "../base/side.h"
#include "../crypto/ecc.h"
#include "hs/wire.h"
#include "rsa.h"

// ---- ECDSA --------------------------------------------------------------------------------------

// A positive INTEGER of DER in its shortest form, to `size` bytes
static void read_integer(reader_t *r, uint8_t *to, uint32_t size) {
    r->bad |= read_number(r, 1) != 2;
    reader_t number = read_list(r, 1);
    uint32_t n = read_left(&number);
    const uint8_t *p = number.at;
    r->bad |= !n || n > 127 || p[0] & 0x80 || (n > 1 && !p[0] && !(p[1] & 0x80));
    if (!r->bad && !p[0])
        p++, n--;
    r->bad |= n > size;
    if (!r->bad)
        memcpy(to + size - n, p, n);
}

bool key_signed_ecdsa(const tls_key_t *k, const uint8_t *hash, uint32_t hash_bytes, const uint8_t *signature, uint32_t n) {
    uECC_Curve c = k->kind == KEY_P256 ? ecc_p256() : k->kind == KEY_P384 ? ecc_p384() : NULL;
    uint8_t raw[96] = {0};
    if (!c)
        return false;
    uint32_t size = uECC_curve_private_key_size(c);
    reader_t all = {signature, signature + n, false};
    all.bad = read_number(&all, 1) != 0x30;
    reader_t r = read_list(&all, 1);
    r.bad |= read_left(&r) > 127;  // a longer one has its length in another form, and none of ours is as long
    read_integer(&r, raw, size);
    read_integer(&r, raw + size, size);
    if (!read_all(&r) || !read_all(&all) || k->n_bytes != 1 + 2 * size || k->n[0] != 4)
        return false;
    side_pause();
    return uECC_verify(k->n + 1, hash, hash_bytes, raw, c);  // checks the key too
}

// A number of 32 bytes as a positive INTEGER of DER in its shortest form
static void put_integer(writer_t *w, const uint8_t *number) {
    uint32_t n = 32;
    while (n > 1 && !*number)
        number++, n--;
    put_number(w, 2, 1);
    put_number(w, n + (*number >> 7), 1);
    if (*number >> 7)
        put_number(w, 0, 1);
    put_bytes(w, number, n);
}

bool key_sign_ecdsa(const uint8_t *secret, const uint8_t *hash, uint32_t hash_bytes, uint8_t signature[KEY_ECDSA_MAX], uint32_t *n) {
    uint8_t raw[64];
    if (!uECC_sign(secret, hash, hash_bytes, raw, ecc_p256()))
        return false;
    writer_t w = {signature, signature + KEY_ECDSA_MAX, false};
    put_number(&w, 0x30, 1);
    uint8_t *list = put_begin(&w, 1);
    put_integer(&w, raw);
    put_integer(&w, raw + 32);
    put_end(&w, list, 1);
    *n = w.at - signature;
    return true;
}

// ---- RSA ----------------------------------------------------------------------------------------

// The number that the signature stands for, in s->t. Returns its length, which is that of the modulus, 0 = there is none
static uint32_t opened(rsa_t *s, const tls_key_t *k, const uint8_t *signature, uint32_t n) {
    return k->kind == KEY_RSA ? rsa_public(s, (uint8_t *)s->t, signature, n, k->n, k->n_bytes, k->e, k->e_bytes) : 0;
}

bool key_signed_pkcs1(const tls_key_t *k, hash_t kind, const uint8_t *hash, const uint8_t *signature, uint32_t n) {
    // DigestInfo with SHA-256, SHA-384 or SHA-512 and the hash after it (RFC 8017, 9.2)
    const uint8_t info[] = {0x30, 0x11 + kind, 0x30, 0x0d, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, kind / 16 - 1, 5, 0, 4, kind};
    rsa_t s;
    const uint8_t *m = (uint8_t *)s.t;
    uint32_t size = opened(&s, k, signature, n), fill = size - 3 - sizeof info - kind;
    if (size < 3 + 8 + sizeof info + kind || m[0] || m[1] != 1 || m[2 + fill])
        return false;
    for (uint32_t i = 0; i < fill; i++)
        if (m[2 + i] != 0xff)
            return false;
    return !memcmp(m + 3 + fill, info, sizeof info) && !memcmp(m + 3 + fill + sizeof info, hash, kind);
}

// MGF1: the mask is the hash of `seed` and a counter, as often as it takes
static void take_mask(hash_t kind, const uint8_t *seed, uint8_t *data, uint32_t n) {
    for (uint32_t count = 0, at = 0; at < n; count++) {
        uint8_t block[HASH_MOST];
        hash_work_t h;
        hash_start(&h, kind);
        hash_add(&h, seed, kind);
        hash_add(&h, (uint8_t[4]){count >> 24, count >> 16, count >> 8, count}, 4);
        hash_end(&h, block);
        for (uint32_t i = 0; i < kind && at < n; i++)
            data[at++] ^= block[i];
    }
}

bool key_signed_pss(const tls_key_t *k, hash_t kind, const uint8_t *hash, const uint8_t *signature, uint32_t n) {
    static const uint8_t zeros[8];
    rsa_t s;
    uint8_t *m = (uint8_t *)s.t, ours[HASH_MOST];
    uint32_t size = opened(&s, k, signature, n);
    if (!size)
        return false;
    // The encoded message has one bit less than the modulus (RFC 8017, 9.1.2), so maybe one byte less
    uint32_t top = __builtin_clz((uint32_t)k->n[k->n_bytes - size]) - 24;  // zeros above the modulus in its first byte
    uint32_t spare = (top + 1) % 8;  // bits of the first byte of the message that are not part of it
    if (top == 7) {
        if (m[0])
            return false;
        m++, size--;
    }
    if (size < 2 * kind + 2 || m[size - 1] != 0xbc || m[0] >> (8 - spare))
        return false;
    uint32_t data = size - kind - 1, fill = data - kind - 1;
    const uint8_t *theirs = m + data;
    take_mask(kind, theirs, m, data);
    m[0] &= 0xff >> spare;
    for (uint32_t i = 0; i < fill; i++)
        if (m[i])
            return false;
    if (m[fill] != 1)
        return false;
    hash_work_t h;
    hash_start(&h, kind);
    hash_add(&h, zeros, sizeof zeros);
    hash_add(&h, hash, kind);
    hash_add(&h, m + fill + 1, kind);  // the salt
    hash_end(&h, ours);
    return !memcmp(ours, theirs, kind);
}
