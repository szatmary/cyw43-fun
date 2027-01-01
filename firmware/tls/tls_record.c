// SPDX-License-Identifier: MIT
#include "tls_record.h"
#include <string.h>
#include "inner.h"

enum { HEADER, NONCE, TEXT, TAG };  // stage
enum { GCM_BLOCK = 16, CHACHA_BLOCK = 64, AAD_BYTES = 13 };

static uint32_t smaller(uint32_t a, uint32_t b) {
    return a < b ? a : b;
}

// ---- Keys ---------------------------------------------------------------------------------------
// AES needs 260 bytes more for a key that is ready for use. They are there once, for the direction used last

static struct {
    const tls_keys_t *owner;
    br_aes_big_ctr_keys aes;
    uint8_t h[GCM_BLOCK];  // of GHASH
} ready;

void tls_record_forget(void) {
    memset(&ready, 0, sizeof ready);
}

static void make_ready(const tls_keys_t *k) {
    static const uint8_t zeros[12];
    if (ready.owner == k)
        return;
    br_aes_big_ctr_init(&ready.aes, k->key, k->aes_bytes);
    memset(ready.h, 0, sizeof ready.h);
    br_aes_big_ctr_run(&ready.aes, zeros, 0, ready.h, sizeof ready.h);
    ready.owner = k;
}

static void copy_gcm(tls_keys_t *k, const br_sslrec_gcm_context *from) {
    const br_aes_big_ctr_keys *aes = (const void *)&from->bc;
    k->aes_bytes = aes->num_rounds == 10 ? 16 : 32;
    br_range_enc32be(k->key, aes->skey, k->aes_bytes / 4);  // the schedule begins with the key itself
    memcpy(k->iv, from->iv, sizeof from->iv);
    k->number = from->seq;
}

static void copy_chapol(tls_keys_t *k, const br_sslrec_chapol_context *from) {
    memcpy(k->key, from->key, sizeof k->key);
    memcpy(k->iv, from->iv, sizeof k->iv);
    k->number = from->seq;
}

void tls_record_keys(tls_reader_t *reader, tls_keys_t *writer, const br_ssl_engine_context *engine) {
    memset(reader, 0, sizeof *reader);
    memset(writer, 0, sizeof *writer);
    tls_record_forget();
    if (engine->in.vtable == &br_sslrec_in_gcm_vtable.inner) {
        copy_gcm(&reader->keys, &engine->in.gcm);
        copy_gcm(writer, &engine->out.gcm);
    } else {
        copy_chapol(&reader->keys, &engine->in.chapol);
        copy_chapol(writer, &engine->out.chapol);
    }
}

// ---- Ciphers ------------------------------------------------------------------------------------

static void key_stream(const tls_keys_t *k, tls_work_t *w, uint32_t counter, uint8_t *data, uint32_t n) {
    if (k->aes_bytes) {
        make_ready(k);
        br_aes_big_ctr_run(&ready.aes, w->nonce, counter, data, n);
    } else
        br_chacha20_ct_run(k->key, w->nonce, counter, data, n);
}

static void convert(const tls_keys_t *k, tls_work_t *w, uint8_t *data, uint32_t n) {
    uint32_t block = k->aes_bytes ? GCM_BLOCK : CHACHA_BLOCK, at = w->done % block;
    uint32_t counter = w->done / block + (k->aes_bytes ? 2 : 1);
    if (at) {  // the rest of a block
        uint8_t stream[CHACHA_BLOCK] = {0};
        uint32_t part = smaller(n, block - at);
        key_stream(k, w, counter++, stream, block);
        for (uint32_t i = 0; i < part; i++)
            data[i] ^= stream[at + i];
        data += part;
        n -= part;
    }
    key_stream(k, w, counter, data, n);
}

static void ghash(const tls_keys_t *k, tls_work_t *w, const void *data, uint32_t n) {  // fills the last block up with zeros
    make_ready(k);
    br_ghash_ctmul(w->ghash.sum, ready.h, data, n);
}

static void add_to_tag(const tls_keys_t *k, tls_work_t *w, const uint8_t *data, uint32_t n) {
    if (!k->aes_bytes) {
        crypto_poly1305_update(&w->poly, data, n);
        return;
    }
    uint32_t have = w->done % GCM_BLOCK;
    if (have) {
        uint32_t part = smaller(n, GCM_BLOCK - have);
        memcpy(w->ghash.block + have, data, part);
        if (have + part < GCM_BLOCK)
            return;
        ghash(k, w, w->ghash.block, GCM_BLOCK);
        data += part;
        n -= part;
    }
    uint32_t rest = n % GCM_BLOCK;
    ghash(k, w, data, n - rest);
    memcpy(w->ghash.block, data + n - rest, rest);
}

static void begin_text(tls_keys_t *k, tls_work_t *w, const uint8_t explicit_nonce[8]) {
    uint8_t aad[16] = {0};
    br_enc64be(aad, k->number++);
    aad[8] = w->type;
    br_enc16be(aad + 9, BR_TLS12);
    br_enc16be(aad + 11, w->text);
    if (k->aes_bytes) {
        memcpy(w->nonce, k->iv, 4);
        memcpy(w->nonce + 4, explicit_nonce, 8);
        memset(w->ghash.sum, 0, sizeof w->ghash.sum);
        ghash(k, w, aad, sizeof aad);
    } else {
        uint8_t key[32] = {0};
        memcpy(w->nonce, k->iv, sizeof w->nonce);
        for (int i = 0; i < 8; i++)
            w->nonce[4 + i] ^= aad[i];
        key_stream(k, w, 0, key, sizeof key);
        crypto_poly1305_init(&w->poly, key);
        crypto_poly1305_update(&w->poly, aad, sizeof aad);
    }
    w->done = 0;
}

static void make_tag(const tls_keys_t *k, tls_work_t *w, uint8_t tag[TLS_AFTER]) {
    uint8_t lengths[16];
    uint32_t rest = w->done % GCM_BLOCK;
    memset(tag, 0, TLS_AFTER);
    if (k->aes_bytes) {
        br_enc64be(lengths, AAD_BYTES * 8);
        br_enc64be(lengths + 8, (uint64_t)w->text * 8);
        ghash(k, w, w->ghash.block, rest);
        ghash(k, w, lengths, sizeof lengths);
        key_stream(k, w, 1, tag, TLS_AFTER);
        for (int i = 0; i < 16; i++)
            tag[i] ^= w->ghash.sum[i];
    } else {
        br_enc64le(lengths, AAD_BYTES);
        br_enc64le(lengths + 8, w->text);
        crypto_poly1305_update(&w->poly, tag, rest ? GCM_BLOCK - rest : 0);  // zeros
        crypto_poly1305_update(&w->poly, lengths, sizeof lengths);
        crypto_poly1305_final(&w->poly, tag);
    }
}

// ---- To send ------------------------------------------------------------------------------------

static tls_work_t sealing;

uint32_t tls_before(const tls_keys_t *k) {
    return k->aes_bytes ? 5 + 8 : 5;
}

void tls_seal_begin(tls_keys_t *k, int type, uint32_t text, uint8_t *before) {
    sealing.type = type;
    sealing.text = text;
    before[0] = type;
    br_enc16be(before + 1, BR_TLS12);
    br_enc16be(before + 3, tls_before(k) - 5 + text + TLS_AFTER);
    if (k->aes_bytes)
        br_enc64be(before + 5, k->number);
    begin_text(k, &sealing, before + 5);
}

void tls_seal_text(const tls_keys_t *k, uint8_t *data, uint32_t n) {
    convert(k, &sealing, data, n);
    add_to_tag(k, &sealing, data, n);
    sealing.done += n;
}

void tls_seal_end(const tls_keys_t *k, uint8_t tag[TLS_AFTER]) {
    make_tag(k, &sealing, tag);
}

uint8_t *tls_seal(tls_keys_t *k, int type, uint8_t *text, size_t *bytes) {
    uint8_t *start = text - tls_before(k);
    tls_seal_begin(k, type, *bytes, start);
    tls_seal_text(k, text, *bytes);
    tls_seal_end(k, text + *bytes);
    *bytes += tls_before(k) + TLS_AFTER;
    return start;
}

// ---- Records ------------------------------------------------------------------------------------

static tls_found_t broken(tls_reader_t *r, int error) {
    r->error = error;
    return TLS_BROKEN;
}

static void text_follows(tls_reader_t *r) {
    begin_text(&r->keys, &r->work, r->part);
    r->stage = r->work.text ? TEXT : TAG;
}

static bool tag_is_right(tls_reader_t *r) {
    uint8_t tag[16];
    make_tag(&r->keys, &r->work, tag);
    uint32_t different = 0;  // the time must not tell where
    for (int i = 0; i < 16; i++)
        different |= tag[i] ^ r->part[i];
    return !different;
}

static tls_found_t header(tls_reader_t *r) {
    tls_work_t *w = &r->work;
    uint32_t around = r->keys.aes_bytes ? 8 + 16 : 16, bytes = br_dec16be(r->part + 3);
    w->type = r->part[0];
    if (br_dec16be(r->part + 1) != BR_TLS12)
        return broken(r, BR_ERR_BAD_VERSION);
    if (w->type != TLS_ALERT && w->type != TLS_HANDSHAKE && w->type != TLS_DATA)
        return broken(r, BR_ERR_UNEXPECTED);
    if (bytes < around || bytes > around + (w->type == TLS_DATA ? TLS_RECORD_MAX : TLS_CONTROL_MAX))
        return broken(r, BR_ERR_BAD_LENGTH);
    w->text = bytes - around;
    if (r->keys.aes_bytes)
        r->stage = NONCE;
    else
        text_follows(r);
    return TLS_MORE;
}

// Alerts, and what a server may send of a handshake now: only the request for another one
static tls_found_t control(tls_reader_t *r) {
    const tls_work_t *w = &r->work;
    tls_found_t found = TLS_MORE;
    const uint8_t *p = r->control, *end = p + w->text;
    if (w->type == TLS_ALERT) {
        for (; end - p >= 2; p += 2)
            if (p[1] == TLS_CLOSE_NOTIFY)
                return TLS_GOODBYE;
            else if (p[0] != 1)  // no warning
                return broken(r, BR_ERR_RECV_FATAL_ALERT + p[1]);
    } else {
        for (; end - p >= 4 && !br_dec32be(p); p += 4)  // HelloRequest: type and length are 0
            found = TLS_ASKS;
    }
    return p == end ? found : broken(r, BR_ERR_UNEXPECTED);
}

static tls_found_t text(tls_reader_t *r, uint8_t *data, uint32_t *bytes, uint32_t room) {
    tls_work_t *w = &r->work;
    bool plain = w->type == TLS_DATA;
    uint32_t n = smaller(*bytes, w->text - w->done);
    *bytes = n = plain ? smaller(n, room) : n;
    add_to_tag(&r->keys, w, data, n);
    convert(&r->keys, w, data, n);
    if (!plain)
        memcpy(r->control + w->done, data, n);
    w->done += n;
    if (w->done == w->text)
        r->stage = TAG;
    return plain && n ? TLS_TEXT : TLS_MORE;
}

tls_found_t tls_reader_take(tls_reader_t *r, uint8_t *data, uint32_t *bytes, uint32_t room) {
    if (r->error) {
        *bytes = 0;
        return TLS_BROKEN;
    }
    if (r->stage == TEXT)
        return text(r, data, bytes, room);
    uint32_t all = r->stage == HEADER ? 5 : r->stage == NONCE ? 8 : 16, n = smaller(*bytes, all - r->have);
    memcpy(r->part + r->have, data, n);
    *bytes = n;
    r->have += n;
    if (r->have < all)
        return TLS_MORE;
    r->have = 0;
    if (r->stage == HEADER)
        return header(r);
    if (r->stage == NONCE) {
        text_follows(r);
        return TLS_MORE;
    }
    r->stage = HEADER;
    if (!tag_is_right(r))
        return broken(r, BR_ERR_BAD_MAC);
    return r->work.type == TLS_DATA ? TLS_SURE : control(r);
}

uint32_t tls_reader_left(const tls_reader_t *r) {
    const tls_work_t *w = &r->work;
    switch (r->stage) {
    case NONCE: return 8 - r->have + w->text + 16;
    case TEXT: return w->text - w->done + 16;
    case TAG: return 16 - r->have;
    default: return 0;
    }
}
