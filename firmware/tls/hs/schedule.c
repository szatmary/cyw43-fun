// SPDX-License-Identifier: MIT
#include "schedule.h"
#include <string.h>
#include "monocypher.h"
#include "wire.h"

uint32_t hash_bytes(const br_hash_class *hash) {
    return hash->desc >> BR_HASHDESC_OUT_OFF & BR_HASHDESC_OUT_MASK;
}

// ---- Transcript ---------------------------------------------------------------------------------

void transcript_start(transcript_t *t) {
    br_sha256_init(&t->sha256);
    br_sha384_init(&t->sha384);
    t->chosen = NULL;
}

void transcript_add(transcript_t *t, const void *data, uint32_t n) {
    if (t->chosen != &t->sha384.vtable)
        br_sha256_update(&t->sha256, data, n);
    if (t->chosen != &t->sha256.vtable)
        br_sha384_update(&t->sha384, data, n);
}

void transcript_choose(transcript_t *t, const br_hash_class *hash) {
    t->chosen = hash == &br_sha256_vtable ? &t->sha256.vtable : &t->sha384.vtable;
}

void transcript_hash(const transcript_t *t, uint8_t hash[HASH_MAX]) {
    (*t->chosen)->out(t->chosen, hash);
}

void transcript_retry(transcript_t *t) {
    uint8_t message[4 + HASH_MAX] = {254, 0, 0, hash_bytes(*t->chosen)};  // message_hash
    transcript_hash(t, message + 4);
    (*t->chosen)->init(t->chosen);
    transcript_add(t, message, 4 + message[3]);
}

// ---- HKDF ---------------------------------------------------------------------------------------

static void hmac(const br_hash_class *hash, const uint8_t *key, const void *data, uint32_t n, uint8_t *to) {
    br_hmac_key_context k;
    br_hmac_context h;
    br_hmac_key_init(&k, hash, key, hash_bytes(hash));
    br_hmac_init(&h, &k, 0);
    br_hmac_update(&h, data, n);
    br_hmac_out(&h, to);
    crypto_wipe(&k, sizeof k);
    crypto_wipe(&h, sizeof h);
}

void expand_label(const br_hash_class *hash, bool datagrams, const uint8_t *secret, const char *label, const uint8_t *context,
                  uint32_t context_bytes, uint8_t *to, uint32_t n) {
    uint8_t info[2 + 1 + 6 + 12 + 1 + HASH_MAX + 1], block[HASH_MAX];
    writer_t w = {info, info + sizeof info, false};
    put_number(&w, n, 2);
    uint8_t *list = put_begin(&w, 1);
    put_bytes(&w, datagrams ? "dtls13" : "tls13 ", 6);
    put_bytes(&w, label, strlen(label));
    put_end(&w, list, 1);
    put_number(&w, context_bytes, 1);
    put_bytes(&w, context, context_bytes);
    put_number(&w, 1, 1);  // the first block of HKDF, and the only one
    if (w.full || n > hash_bytes(hash))
        __builtin_trap();
    hmac(hash, secret, info, w.at - info, block);
    memcpy(to, block, n);
    crypto_wipe(block, sizeof block);
}

void finished_mac(const br_hash_class *hash, bool datagrams, const uint8_t *secret, const transcript_t *t,
                  uint8_t mac[HASH_MAX]) {
    uint8_t key[HASH_MAX], sum[HASH_MAX];
    expand_label(hash, datagrams, secret, "finished", NULL, 0, key, hash_bytes(hash));
    transcript_hash(t, sum);
    hmac(hash, key, sum, hash_bytes(hash), mac);
    crypto_wipe(key, sizeof key);
}

// ---- Schedule -----------------------------------------------------------------------------------

static const uint8_t zeros[HASH_MAX];

void schedule_start(schedule_t *s, const br_hash_class *hash, bool datagrams, const uint8_t *psk) {
    s->hash = hash;
    s->datagrams = datagrams;
    hmac(hash, zeros, psk ? psk : zeros, hash_bytes(hash), s->secret);
}

void schedule_next(schedule_t *s, const uint8_t *input, uint32_t n) {
    uint8_t salt[HASH_MAX], nothing[HASH_MAX];
    br_hash_compat_context h;
    s->hash->init(&h.vtable);
    s->hash->out(&h.vtable, nothing);
    expand_label(s->hash, s->datagrams, s->secret, "derived", nothing, hash_bytes(s->hash), salt, hash_bytes(s->hash));
    hmac(s->hash, salt, input ? input : zeros, input ? n : hash_bytes(s->hash), s->secret);
    crypto_wipe(salt, sizeof salt);
}

void schedule_derive(const schedule_t *s, const char *label, const transcript_t *t, uint8_t to[HASH_MAX]) {
    uint8_t sum[HASH_MAX];
    transcript_hash(t, sum);
    expand_label(s->hash, s->datagrams, s->secret, label, sum, hash_bytes(s->hash), to, hash_bytes(s->hash));
}
