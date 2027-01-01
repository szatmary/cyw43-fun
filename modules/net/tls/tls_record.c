// SPDX-License-Identifier: MIT
#include "tls_record.h"
#include <string.h>
#include "inner.h"

enum { HEADER, NONCE, TEXT, TAG };  // stage
enum { GCM_BLOCK = 16, CHACHA_BLOCK = 64, AAD_BYTES = 13 };

static uint32_t smaller(uint32_t a, uint32_t b) {
    return a < b ? a : b;
}

void tls_record_keys(tls_reader_t *reader, tls_keys_t *writer, const br_ssl_engine_context *engine) {
    memset(reader, 0, sizeof *reader);
    reader->gcm = engine->in.vtable == &br_sslrec_in_gcm_vtable.inner;
    if (reader->gcm) {
        reader->keys.gcm = engine->in.gcm;
        writer->gcm = engine->out.gcm;
    } else {
        reader->keys.chapol = engine->in.chapol;
        writer->chapol = engine->out.chapol;
    }
}

uint8_t *tls_seal(tls_keys_t *k, int type, uint8_t *text, size_t *bytes) {
    return k->out->encrypt(&k->out, type, BR_TLS12, text, bytes);
}

// ---- Ciphers ------------------------------------------------------------------------------------

static void key_stream(tls_reader_t *r, uint32_t counter, uint8_t *data, uint32_t n) {
    const br_block_ctr_class **aes = &r->keys.gcm.bc.vtable;
    if (r->gcm)
        (*aes)->run(aes, r->nonce, counter, data, n);
    else
        r->keys.chapol.ichacha(r->keys.chapol.key, r->nonce, counter, data, n);
}

static void decrypt(tls_reader_t *r, uint8_t *data, uint32_t n) {
    uint32_t block = r->gcm ? GCM_BLOCK : CHACHA_BLOCK, at = r->done % block;
    uint32_t counter = r->done / block + (r->gcm ? 2 : 1);
    if (at) {  // the rest of a block
        uint8_t stream[CHACHA_BLOCK] = {0};
        uint32_t k = smaller(n, block - at);
        key_stream(r, counter++, stream, block);
        for (uint32_t i = 0; i < k; i++)
            data[i] ^= stream[at + i];
        data += k;
        n -= k;
    }
    key_stream(r, counter, data, n);
}

static void ghash(tls_reader_t *r, const void *data, uint32_t n) {  // fills the last block up with zeros
    r->keys.gcm.gh(r->ghash.sum, r->keys.gcm.h, data, n);
}

static void add_to_tag(tls_reader_t *r, const uint8_t *data, uint32_t n) {
    if (!r->gcm) {
        crypto_poly1305_update(&r->poly, data, n);
        return;
    }
    uint32_t have = r->done % GCM_BLOCK;
    if (have) {
        uint32_t k = smaller(n, GCM_BLOCK - have);
        memcpy(r->ghash.block + have, data, k);
        if (have + k < GCM_BLOCK)
            return;
        ghash(r, r->ghash.block, GCM_BLOCK);
        data += k;
        n -= k;
    }
    uint32_t rest = n % GCM_BLOCK;
    ghash(r, data, n - rest);
    memcpy(r->ghash.block, data + n - rest, rest);
}

static uint64_t next_number(tls_reader_t *r) {
    return r->gcm ? r->keys.gcm.seq++ : r->keys.chapol.seq++;
}

static void begin_text(tls_reader_t *r) {
    uint64_t number = next_number(r);
    uint8_t aad[16] = {0};
    br_enc64be(aad, number);
    aad[8] = r->type;
    br_enc16be(aad + 9, BR_TLS12);
    br_enc16be(aad + 11, r->text);
    if (r->gcm) {
        memcpy(r->nonce, r->keys.gcm.iv, 4);
        memcpy(r->nonce + 4, r->part, 8);
        memset(r->ghash.sum, 0, sizeof r->ghash.sum);
        ghash(r, aad, sizeof aad);
    } else {
        uint8_t key[32] = {0};
        memcpy(r->nonce, r->keys.chapol.iv, sizeof r->nonce);
        for (int i = 0; i < 8; i++)
            r->nonce[4 + i] ^= aad[i];
        key_stream(r, 0, key, sizeof key);
        crypto_poly1305_init(&r->poly, key);
        crypto_poly1305_update(&r->poly, aad, sizeof aad);
    }
    r->done = 0;
    r->stage = r->text ? TEXT : TAG;
}

static bool tag_is_right(tls_reader_t *r) {
    uint8_t tag[16] = {0}, lengths[16];
    uint32_t rest = r->done % GCM_BLOCK;
    if (r->gcm) {
        br_enc64be(lengths, AAD_BYTES * 8);
        br_enc64be(lengths + 8, (uint64_t)r->text * 8);
        ghash(r, r->ghash.block, rest);
        ghash(r, lengths, sizeof lengths);
        key_stream(r, 1, tag, sizeof tag);
        for (int i = 0; i < 16; i++)
            tag[i] ^= r->ghash.sum[i];
    } else {
        br_enc64le(lengths, AAD_BYTES);
        br_enc64le(lengths + 8, r->text);
        crypto_poly1305_update(&r->poly, tag, rest ? GCM_BLOCK - rest : 0);  // zeros
        crypto_poly1305_update(&r->poly, lengths, sizeof lengths);
        crypto_poly1305_final(&r->poly, tag);
    }
    uint32_t different = 0;  // the time must not tell where
    for (int i = 0; i < 16; i++)
        different |= tag[i] ^ r->part[i];
    return !different;
}

// ---- Records ------------------------------------------------------------------------------------

static tls_found_t broken(tls_reader_t *r, int error) {
    r->error = error;
    return TLS_BROKEN;
}

static tls_found_t header(tls_reader_t *r) {
    uint32_t around = r->gcm ? 8 + 16 : 16, bytes = br_dec16be(r->part + 3);
    r->type = r->part[0];
    if (br_dec16be(r->part + 1) != BR_TLS12)
        return broken(r, BR_ERR_BAD_VERSION);
    if (r->type != TLS_ALERT && r->type != TLS_HANDSHAKE && r->type != TLS_DATA)
        return broken(r, BR_ERR_UNEXPECTED);
    if (bytes < around || bytes > around + (r->type == TLS_DATA ? TLS_RECORD_MAX : TLS_CONTROL_MAX))
        return broken(r, BR_ERR_BAD_LENGTH);
    r->text = bytes - around;
    if (r->gcm)
        r->stage = NONCE;
    else
        begin_text(r);
    return TLS_MORE;
}

// Alerts, and what a server may send of a handshake now: only the request for another one
static tls_found_t control(tls_reader_t *r) {
    tls_found_t found = TLS_MORE;
    const uint8_t *p = r->control, *end = p + r->text;
    if (r->type == TLS_ALERT) {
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
    bool plain = r->type == TLS_DATA;
    uint32_t n = smaller(*bytes, r->text - r->done);
    *bytes = n = plain ? smaller(n, room) : n;
    add_to_tag(r, data, n);
    decrypt(r, data, n);
    if (!plain)
        memcpy(r->control + r->done, data, n);
    r->done += n;
    if (r->done == r->text)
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
        begin_text(r);
        return TLS_MORE;
    }
    r->stage = HEADER;
    if (!tag_is_right(r))
        return broken(r, BR_ERR_BAD_MAC);
    return r->type == TLS_DATA ? TLS_SURE : control(r);
}
