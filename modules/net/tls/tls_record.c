// SPDX-License-Identifier: MIT
#include "tls_record.h"
#include <string.h>
#include "inner.h"

enum { HEADER, NONCE, TEXT, TAG };  // stage
enum { GCM_BLOCK = 16, CHACHA_BLOCK = 64, AAD_BYTES = 13 };

static uint32_t smaller(uint32_t a, uint32_t b) {
    return a < b ? a : b;
}

void tls_record_keys(tls_reader_t *reader, tls_cipher_t *writer, const br_ssl_engine_context *engine) {
    memset(reader, 0, sizeof *reader);
    reader->cipher.gcm = writer->gcm = engine->in.vtable == &br_sslrec_in_gcm_vtable.inner;
    if (writer->gcm) {
        reader->cipher.keys.gcm = engine->in.gcm;
        writer->keys.gcm = engine->out.gcm;
    } else {
        reader->cipher.keys.chapol = engine->in.chapol;
        writer->keys.chapol = engine->out.chapol;
    }
}

// ---- Ciphers ------------------------------------------------------------------------------------

static void key_stream(tls_cipher_t *c, uint32_t counter, uint8_t *data, uint32_t n) {
    const br_block_ctr_class **aes = &c->keys.gcm.bc.vtable;
    if (c->gcm)
        (*aes)->run(aes, c->nonce, counter, data, n);
    else
        c->keys.chapol.ichacha(c->keys.chapol.key, c->nonce, counter, data, n);
}

static void convert(tls_cipher_t *c, uint8_t *data, uint32_t n) {
    uint32_t block = c->gcm ? GCM_BLOCK : CHACHA_BLOCK, at = c->done % block;
    uint32_t counter = c->done / block + (c->gcm ? 2 : 1);
    if (at) {  // the rest of a block
        uint8_t stream[CHACHA_BLOCK] = {0};
        uint32_t k = smaller(n, block - at);
        key_stream(c, counter++, stream, block);
        for (uint32_t i = 0; i < k; i++)
            data[i] ^= stream[at + i];
        data += k;
        n -= k;
    }
    key_stream(c, counter, data, n);
}

static void ghash(tls_cipher_t *c, const void *data, uint32_t n) {  // fills the last block up with zeros
    c->keys.gcm.gh(c->ghash.sum, c->keys.gcm.h, data, n);
}

static void add_to_tag(tls_cipher_t *c, const uint8_t *data, uint32_t n) {
    if (!c->gcm) {
        crypto_poly1305_update(&c->poly, data, n);
        return;
    }
    uint32_t have = c->done % GCM_BLOCK;
    if (have) {
        uint32_t k = smaller(n, GCM_BLOCK - have);
        memcpy(c->ghash.block + have, data, k);
        if (have + k < GCM_BLOCK)
            return;
        ghash(c, c->ghash.block, GCM_BLOCK);
        data += k;
        n -= k;
    }
    uint32_t rest = n % GCM_BLOCK;
    ghash(c, data, n - rest);
    memcpy(c->ghash.block, data + n - rest, rest);
}

static uint64_t next_number(tls_cipher_t *c) {
    return c->gcm ? c->keys.gcm.seq++ : c->keys.chapol.seq++;
}

static void begin_text(tls_cipher_t *c, const uint8_t explicit_nonce[8]) {
    uint64_t number = next_number(c);
    uint8_t aad[16] = {0};
    br_enc64be(aad, number);
    aad[8] = c->type;
    br_enc16be(aad + 9, BR_TLS12);
    br_enc16be(aad + 11, c->text);
    if (c->gcm) {
        memcpy(c->nonce, c->keys.gcm.iv, 4);
        memcpy(c->nonce + 4, explicit_nonce, 8);
        memset(c->ghash.sum, 0, sizeof c->ghash.sum);
        ghash(c, aad, sizeof aad);
    } else {
        uint8_t key[32] = {0};
        memcpy(c->nonce, c->keys.chapol.iv, sizeof c->nonce);
        for (int i = 0; i < 8; i++)
            c->nonce[4 + i] ^= aad[i];
        key_stream(c, 0, key, sizeof key);
        crypto_poly1305_init(&c->poly, key);
        crypto_poly1305_update(&c->poly, aad, sizeof aad);
    }
    c->done = 0;
}

void tls_tag(tls_cipher_t *c, uint8_t tag[TLS_AFTER]) {
    uint8_t lengths[16];
    uint32_t rest = c->done % GCM_BLOCK;
    memset(tag, 0, TLS_AFTER);
    if (c->gcm) {
        br_enc64be(lengths, AAD_BYTES * 8);
        br_enc64be(lengths + 8, (uint64_t)c->text * 8);
        ghash(c, c->ghash.block, rest);
        ghash(c, lengths, sizeof lengths);
        key_stream(c, 1, tag, TLS_AFTER);
        for (int i = 0; i < 16; i++)
            tag[i] ^= c->ghash.sum[i];
    } else {
        br_enc64le(lengths, AAD_BYTES);
        br_enc64le(lengths + 8, c->text);
        crypto_poly1305_update(&c->poly, tag, rest ? GCM_BLOCK - rest : 0);  // zeros
        crypto_poly1305_update(&c->poly, lengths, sizeof lengths);
        crypto_poly1305_final(&c->poly, tag);
    }
}

// ---- To send ------------------------------------------------------------------------------------

uint32_t tls_before(const tls_cipher_t *c) {
    return c->gcm ? 5 + 8 : 5;
}

void tls_seal_begin(tls_cipher_t *c, int type, uint32_t text, uint8_t *before) {
    c->type = type;
    c->text = text;
    before[0] = type;
    br_enc16be(before + 1, BR_TLS12);
    br_enc16be(before + 3, tls_before(c) - 5 + text + TLS_AFTER);
    if (c->gcm)
        br_enc64be(before + 5, c->keys.gcm.seq);
    begin_text(c, before + 5);
}

void tls_seal_text(tls_cipher_t *c, uint8_t *data, uint32_t n) {
    convert(c, data, n);
    add_to_tag(c, data, n);
    c->done += n;
}

uint8_t *tls_seal(tls_cipher_t *c, int type, uint8_t *text, size_t *bytes) {
    uint8_t *start = text - tls_before(c);
    tls_seal_begin(c, type, *bytes, start);
    tls_seal_text(c, text, *bytes);
    tls_tag(c, text + *bytes);
    *bytes += tls_before(c) + TLS_AFTER;
    return start;
}

// ---- Records ------------------------------------------------------------------------------------

static tls_found_t broken(tls_reader_t *r, int error) {
    r->error = error;
    return TLS_BROKEN;
}

static void text_follows(tls_reader_t *r) {
    begin_text(&r->cipher, r->part);
    r->stage = r->cipher.text ? TEXT : TAG;
}

static bool tag_is_right(tls_reader_t *r) {
    uint8_t tag[16];
    tls_tag(&r->cipher, tag);
    uint32_t different = 0;  // the time must not tell where
    for (int i = 0; i < 16; i++)
        different |= tag[i] ^ r->part[i];
    return !different;
}

static tls_found_t header(tls_reader_t *r) {
    tls_cipher_t *c = &r->cipher;
    uint32_t around = c->gcm ? 8 + 16 : 16, bytes = br_dec16be(r->part + 3);
    c->type = r->part[0];
    if (br_dec16be(r->part + 1) != BR_TLS12)
        return broken(r, BR_ERR_BAD_VERSION);
    if (c->type != TLS_ALERT && c->type != TLS_HANDSHAKE && c->type != TLS_DATA)
        return broken(r, BR_ERR_UNEXPECTED);
    if (bytes < around || bytes > around + (c->type == TLS_DATA ? TLS_RECORD_MAX : TLS_CONTROL_MAX))
        return broken(r, BR_ERR_BAD_LENGTH);
    c->text = bytes - around;
    if (c->gcm)
        r->stage = NONCE;
    else
        text_follows(r);
    return TLS_MORE;
}

// Alerts, and what a server may send of a handshake now: only the request for another one
static tls_found_t control(tls_reader_t *r) {
    const tls_cipher_t *c = &r->cipher;
    tls_found_t found = TLS_MORE;
    const uint8_t *p = r->control, *end = p + c->text;
    if (c->type == TLS_ALERT) {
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
    tls_cipher_t *c = &r->cipher;
    bool plain = c->type == TLS_DATA;
    uint32_t n = smaller(*bytes, c->text - c->done);
    *bytes = n = plain ? smaller(n, room) : n;
    add_to_tag(c, data, n);
    convert(c, data, n);
    if (!plain)
        memcpy(r->control + c->done, data, n);
    c->done += n;
    if (c->done == c->text)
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
    return r->cipher.type == TLS_DATA ? TLS_SURE : control(r);
}
