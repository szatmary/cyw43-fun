// SPDX-License-Identifier: MIT
#include "sae.h"
#include <string.h>
#include "../crypto/sha256.h"
#include "kdf.h"
#include "wipe.h"

enum { ELEMENT = 255, REJECTED_GROUPS = 92, TOKEN = 93 };  // the first is the type of all elements with a second type

static void draw(uint8_t number[SAE_NUMBER]) {
    do
        sae_random(number, SAE_NUMBER);
    while (!sae_number_good(number));
}

bool sae_begin(sae_t *s, bool by_hash, const void *secret, const uint8_t ours[6], const uint8_t theirs[6]) {
    uint8_t hide[SAE_NUMBER];
    memset(s, 0, sizeof *s);
    s->by_hash = by_hash;
    if (!(by_hash ? sae_hash_for(secret, ours, theirs, s->element) : sae_hunt(secret, ours, theirs, s->element)))
        return false;
    do {
        draw(s->number), draw(hide);
        sae_number_add(s->number, hide, s->mine);
    } while (!sae_number_good(s->mine));
    bool good = sae_multiply(hide, s->element, s->mine + SAE_NUMBER);
    sae_negative(s->mine + SAE_NUMBER);
    wipe(hide, sizeof hide);
    return good;
}

uint32_t sae_commit(const sae_t *s, const uint8_t *token, uint32_t token_bytes, uint8_t to[SAE_COMMIT_MOST]) {
    uint8_t *p = to;
    *p++ = SAE_GROUP, *p++ = 0;
    if (!s->by_hash)
        memcpy(p, token, token_bytes), p += token_bytes;
    memcpy(p, s->mine, sizeof s->mine), p += sizeof s->mine;
    if (s->by_hash && token_bytes) {
        *p++ = ELEMENT, *p++ = 1 + token_bytes, *p++ = TOKEN;
        memcpy(p, token, token_bytes), p += token_bytes;
    }
    return p - to;
}

// The content of an element behind the commit, NULL = there is none
static const uint8_t *find(const uint8_t *p, uint32_t bytes, uint8_t type, uint32_t *size) {
    for (; bytes >= 2 && bytes >= 2u + p[1]; bytes -= 2 + p[1], p += 2 + p[1])
        if (p[0] == ELEMENT && p[1] && p[2] == type) {
            *size = p[1] - 1;
            return p + 3;
        }
    return NULL;
}

const uint8_t *sae_token(bool by_hash, const uint8_t *in, uint32_t bytes, uint32_t *token_bytes) {
    if (bytes < 2 || in[0] != SAE_GROUP || in[1])
        return NULL;
    if (by_hash) {
        const uint8_t *token = find(in + 2, bytes - 2, TOKEN, token_bytes);
        return token && *token_bytes && *token_bytes < SAE_TOKEN ? token : NULL;
    }
    *token_bytes = bytes - 2;
    return *token_bytes && *token_bytes <= SAE_TOKEN ? in + 2 : NULL;
}

uint32_t sae_want_token(bool by_hash, const uint8_t *token, uint32_t token_bytes, uint8_t *to) {
    uint8_t *p = to;
    *p++ = SAE_GROUP, *p++ = 0;
    if (by_hash)
        *p++ = ELEMENT, *p++ = 1 + token_bytes, *p++ = TOKEN;
    memcpy(p, token, token_bytes);
    return p + token_bytes - to;
}

uint32_t sae_cut_token(bool by_hash, uint8_t *in, uint32_t bytes, uint8_t token[SAE_TOKEN], uint32_t *token_bytes) {
    *token_bytes = 0;
    if (bytes <= SAE_COMMIT)
        return bytes;
    if (!by_hash) {
        uint32_t n = bytes - SAE_COMMIT;
        if (n > SAE_TOKEN)
            return 0;
        memcpy(token, in + 2, *token_bytes = n);
        memmove(in + 2, in + 2 + n, SAE_COMMIT - 2);
        return SAE_COMMIT;
    }
    const uint8_t *t = find(in + SAE_COMMIT, bytes - SAE_COMMIT, TOKEN, token_bytes);
    if (!t)
        return bytes;
    memcpy(token, t, *token_bytes);
    return t - 3 - in;  // it is the last element that we know
}

// What the other side has refused before. Group 19 is the only one that we have, so it cannot be one of them: somebody has changed
// what we sent. Others are part of the key
static bool take_rejected(const uint8_t *in, uint32_t bytes, uint8_t salt[32]) {
    uint32_t n;
    const uint8_t *groups = find(in, bytes, REJECTED_GROUPS, &n);
    if (!groups)
        return true;
    if (n > 32 || n % 2)
        return false;
    for (uint32_t i = 0; i < n; i += 2)
        if (groups[i] == SAE_GROUP && !groups[i + 1])
            return false;
    memcpy(salt, groups, n);
    return true;
}

sae_result_t sae_take_commit(sae_t *s, const uint8_t *in, uint32_t bytes) {
    if (bytes < SAE_COMMIT || in[0] != SAE_GROUP || in[1])
        return SAE_BAD;
    uint8_t salt[32] = {0}, point[SAE_POINT], seed[32], sum[SAE_NUMBER], keys[64];
    const uint8_t *scalar = in + 2, *element = scalar + SAE_NUMBER;
    if (!memcmp(scalar, s->mine, sizeof s->mine))
        return SAE_OURS;
    if (!sae_number_good(scalar) || !sae_on_curve(element) ||
        (s->by_hash && !take_rejected(in + SAE_COMMIT, bytes - SAE_COMMIT, salt)))
        return SAE_BAD;
    memcpy(s->theirs, scalar, sizeof s->theirs);
    bool good = sae_multiply(scalar, s->element, point) && sae_add(point, element, point) && sae_multiply(s->number, point, point);
    if (good) {
        sha256_mac_t m;
        sha256_mac_start(&m, salt);
        sha256_mac_add(&m, point, SAE_NUMBER);  // its x
        sha256_mac_end(&m, seed);
        sae_number_add(s->mine, s->theirs, sum);
        kdf(seed, "SAE KCK and PMK", sum, sizeof sum, keys, sizeof keys);
        memcpy(s->kck, keys, 32), memcpy(s->pmk, keys + 32, 32), memcpy(s->pmkid, sum, sizeof s->pmkid);
    }
    wipe(point, sizeof point), wipe(seed, sizeof seed), wipe(keys, sizeof keys);
    return good ? SAE_GOOD : SAE_BAD;
}

static void prove(const sae_t *s, const uint8_t count[2], const uint8_t *first, const uint8_t *second, uint8_t to[32]) {
    sha256_mac_t m;
    sha256_mac_start(&m, s->kck);
    sha256_mac_add(&m, count, 2);
    sha256_mac_add(&m, first, sizeof s->mine);
    sha256_mac_add(&m, second, sizeof s->mine);
    sha256_mac_end(&m, to);
}

void sae_confirm(sae_t *s, uint8_t to[SAE_CONFIRM]) {
    s->confirms += s->confirms < 0xffff;
    to[0] = s->confirms, to[1] = s->confirms >> 8;
    prove(s, to, s->mine, s->theirs, to + 2);
}

bool sae_take_confirm(const sae_t *s, const uint8_t *in, uint32_t bytes) {
    uint8_t right[32], x = 0;
    if (bytes < SAE_CONFIRM)
        return false;
    prove(s, in, s->theirs, s->mine, right);
    for (uint32_t i = 0; i < sizeof right; i++)
        x |= right[i] ^ in[2 + i];
    wipe(right, sizeof right);
    return !x;
}
