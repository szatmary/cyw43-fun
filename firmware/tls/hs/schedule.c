// SPDX-License-Identifier: MIT
#include "schedule.h"
#include <string.h>
#include "monocypher.h"
#include "wire.h"

// ---- Transcript ---------------------------------------------------------------------------------

void transcript_start(transcript_t *t) {
    hash_start(&t->sha256, HASH_SHA256);
    hash_start(&t->sha384, HASH_SHA384);
    t->chosen = 0;
}

void transcript_add(transcript_t *t, const void *data, uint32_t n) {
    if (t->chosen != HASH_SHA384)
        hash_add(&t->sha256, data, n);
    if (t->chosen != HASH_SHA256)
        hash_add(&t->sha384, data, n);
}

void transcript_choose(transcript_t *t, hash_t hash) {
    t->chosen = hash;
}

static hash_work_t *chosen(transcript_t *t) {
    return t->chosen == HASH_SHA256 ? &t->sha256 : &t->sha384;
}

void transcript_hash(const transcript_t *t, uint8_t hash[HASH_MAX]) {
    hash_so_far(chosen((transcript_t *)t), hash);
}

void transcript_retry(transcript_t *t) {
    uint8_t message[4 + HASH_MAX] = {254, 0, 0, t->chosen};  // message_hash
    transcript_hash(t, message + 4);
    hash_start(chosen(t), t->chosen);
    transcript_add(t, message, 4 + message[3]);
}

// ---- HKDF ---------------------------------------------------------------------------------------

void expand_label(hash_t hash, bool datagrams, const uint8_t *secret, const char *label, const uint8_t *context,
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
    if (w.full || n > hash)
        __builtin_trap();
    hash_mac(hash, secret, hash, info, w.at - info, block);
    memcpy(to, block, n);
    crypto_wipe(block, sizeof block);
}

void finished_mac(hash_t hash, bool datagrams, const uint8_t *secret, const transcript_t *t, uint8_t mac[HASH_MAX]) {
    uint8_t key[HASH_MAX], sum[HASH_MAX];
    expand_label(hash, datagrams, secret, "finished", NULL, 0, key, hash);
    transcript_hash(t, sum);
    hash_mac(hash, key, hash, sum, hash, mac);
    crypto_wipe(key, sizeof key);
}

// ---- Schedule -----------------------------------------------------------------------------------

static const uint8_t zeros[HASH_MAX];

void schedule_start(schedule_t *s, hash_t hash, bool datagrams, const uint8_t *psk) {
    s->hash = hash;
    s->datagrams = datagrams;
    hash_mac(hash, zeros, hash, psk ? psk : zeros, hash, s->secret);
}

void schedule_next(schedule_t *s, const uint8_t *input, uint32_t n) {
    uint8_t salt[HASH_MAX], nothing[HASH_MAX];
    hash_of(s->hash, NULL, 0, nothing);
    expand_label(s->hash, s->datagrams, s->secret, "derived", nothing, s->hash, salt, s->hash);
    hash_mac(s->hash, salt, s->hash, input ? input : zeros, input ? n : s->hash, s->secret);
    crypto_wipe(salt, sizeof salt);
}

void schedule_derive(const schedule_t *s, const char *label, const transcript_t *t, uint8_t to[HASH_MAX]) {
    uint8_t sum[HASH_MAX];
    transcript_hash(t, sum);
    expand_label(s->hash, s->datagrams, s->secret, label, sum, s->hash, to, s->hash);
}
