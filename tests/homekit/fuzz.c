// SPDX-License-Identifier: MIT
// Random and spoiled input for the readers and the connections of modules/net/homekit: fuzz <seed>
// <seconds>. The sanitizers find reading and writing out of place, the checks here find wrong
// results.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "accessory.h"
#include "hk_ip.h"
#include "hk_json.h"
#include "monocypher.h"

static uint32_t state;

static uint32_t any(uint32_t below) {
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    return state % below;
}

static void must(bool good, const char *what) {
    if (!good) {
        fprintf(stderr, "%s\n", what);
        abort();
    }
}

static uint32_t spoil(uint8_t *data, uint32_t bytes, uint32_t size) {
    for (uint32_t n = any(4); n && bytes; n--) {
        uint32_t at = any(bytes);
        switch (any(4)) {
        case 0:
            data[at] = any(256);
            break;
        case 1:
            data[at] ^= 1 << any(8);
            break;
        case 2:
            bytes = at;
            break;
        case 3:
            if (bytes < size) {
                memmove(data + at + 1, data + at, bytes - at);
                bytes++;
            }
        }
    }
    return bytes;
}

// Each input is in memory of just its size, so that the sanitizer sees one byte too many
static uint8_t *exact(const void *data, uint32_t bytes) {
    uint8_t *copy = malloc(bytes + !bytes);
    memcpy(copy, data, bytes);
    return copy;
}

static void fuzz_tlv(void) {
    uint8_t value[600], back[600], list[1300];
    hk_out_t o = {.data = list, .size = any(4) ? sizeof list : any(1300)};
    uint32_t n = any(600), type = any(20);
    for (uint32_t i = 0; i < n; i++)
        value[i] = any(256);
    hk_tlv_put(&o, 20, value, any(300));
    hk_tlv_put(&o, type, value, n);
    hk_tlv_put_byte(&o, 21, 7);
    must(o.n <= o.size, "writes too much");
    hk_in_t whole = hk_in(list, o.n);
    if (!o.full) {
        must(hk_tlv_get(whole, type, back, sizeof back) == (int)n && !memcmp(value, back, n),
             "TLV8 back");
        must(hk_tlv_byte(whole, 21) == 7, "TLV8 byte");
        must(!n || hk_tlv_get(whole, type, back, n - 1) == TLV_BAD, "TLV8 too long");
    }
    uint32_t bytes = spoil(list, o.n, sizeof list), size = any(600);
    uint8_t *copy = exact(list, bytes), *to = malloc(size + 1);
    must(hk_tlv_get(hk_in(copy, bytes), any(25), to, size) <= (int)size, "TLV8 size");
    free(to);
    free(copy);
}

static void fuzz_json(void) {
    static const char *const good[] = {
        "{\"characteristics\":[{\"iid\":2,\"value\":true},{\"ev\":-1.5e2}],\"pid\":9999999999}",
        "[[],{},[{\"a\\u00e4\\n\":[null,0.25]}],\"x\",1E+3]",
        "{\"ttl\": 2000 , \"pid\" :\t11122333 }",
    };
    uint8_t text[200];
    const char *from = good[any(3)];
    uint32_t bytes = strlen(from);
    memcpy(text, from, bytes);
    bytes = spoil(text, bytes, sizeof text);
    uint8_t *copy = exact(text, bytes);
    json_in_t j = {.in = hk_in(copy, bytes)};
    json_value_t v;
    bool first = true;
    char key[5];
    if (any(2)) {
        json_value(&j, &v);
        json_end(&j);
    } else if (json_open(&j, '{')) {
        while (json_next(&j, &first, key, sizeof key) && json_value(&j, &v)) {
            uint64_t u;
            int32_t i;
            float f;
            json_to_uint(&v, &u);
            json_to_int(&v, &i);
            json_to_float(&v, &f);
        }
    }
    must(j.in.at <= j.in.end, "JSON reads too much");
    free(copy);
}

static void fuzz_float(void) {
    union {
        uint32_t u;
        float f;
    } x = {.u = any(~0u)};

    uint8_t text[64];
    hk_out_t o = {.data = text, .size = sizeof text};
    json_value_t v;
    float back = 0;
    if (x.f != x.f || x.f > 1e30f || x.f < -1e30f)
        return;
    json_put_float(&o, x.f);
    json_in_t j = {.in = hk_in(text, o.n)};
    must(!o.full && json_value(&j, &v) && json_end(&j) && json_to_float(&v, &back), "float");
    float difference = back > x.f ? back - x.f : x.f - back, size = x.f < 0 ? -x.f : x.f;
    if (difference > size * 2e-6f + 1e-6f) {
        fprintf(stderr, "%.9g became %.*s\n", x.f, (int)o.n, text);
        abort();
    }
}

// ---- Connections --------------------------------------------------------------------------------

static hk_ip_t h;
static uint32_t now, parts, secured;

enum { PLAIN = 3000, FRAME = 18 };

static uint32_t request(uint8_t *to, uint32_t size) {
    static const char *const lines[] = {
        "GET /accessories",
        "GET /characteristics?id=1.2,1.9&meta=1&ev=1",
        "PUT /characteristics",
        "PUT /prepare",
        "POST /pairings",
        "POST /pair-setup",
        "POST /pair-verify",
        "POST /identify",
        "GET /",
    };
    static const char *const bodies[] = {
        "{\"characteristics\":[{\"aid\":1,\"iid\":13,\"ev\":true,\"value\":1,\"r\":true}]}",
        "{\"ttl\":100,\"pid\":3}",
    };
    uint8_t list[900];
    hk_out_t o = {.data = list, .size = sizeof list};
    const void *body = list;
    uint32_t kind = any(9);
    if (kind == 2 || kind == 3) {
        body = bodies[kind - 2];
        o.n = strlen(body);
    } else if (kind >= 4 && kind <= 6) {
        hk_tlv_put_byte(&o, TLV_STATE, any(5) ? 1 : 3);
        hk_tlv_put_byte(&o, TLV_METHOD, kind == 4 ? 3 + any(3) : 0);
        hk_tlv_put(&o, TLV_IDENTIFIER, &"abcdefgh"[any(2)], any(5));  // "a" and "b" exist
        hk_tlv_put(&o, TLV_PUBLIC_KEY, h.scratch, any(2) ? 32 : any(390));
        hk_tlv_put(&o, TLV_PROOF, h.scratch, 64);
        hk_tlv_put_byte(&o, TLV_PERMISSIONS, any(2));
    }
    const char *form = "%s HTTP/1.1\r\nHost: x\r\nContent-Length: %u\r\n\r\n";
    int head = snprintf((char *)to, size, form, lines[kind], o.n);
    memcpy(to + head, body, o.n);
    return any(3) ? head + o.n : spoil(to, head + o.n, size);
}

static uint32_t frames(uint8_t *to, const uint8_t *from, uint32_t bytes, const uint8_t key[32],
                       uint64_t *count) {
    uint32_t n = 0;
    for (uint32_t at = 0, part; at < bytes; at += part, n += part + FRAME) {
        part = 1 + any(bytes - at);
        part = part > HK_IP_PLAIN ? HK_IP_PLAIN : part;
        uint8_t nonce[12] = {0};
        for (int i = 0; i < 8; i++)
            nonce[4 + i] = *count >> 8 * i;
        ++*count;
        crypto_aead_ctx a;
        to[n] = part;
        to[n + 1] = part >> 8;
        crypto_aead_init_ietf(&a, key, nonce);
        crypto_aead_write(&a, to + n + 2, to + n + 2 + part, to + n, 2, from + at, part);
    }
    return any(20) ? n : spoil(to, n, n);
}

static void fuzz_connection(void) {
    static uint8_t plain[PLAIN], sent[PLAIN * (1 + FRAME)];
    static uint8_t ring[HK_IP_RING_MIN];
    int i = hk_ip_open(&h, now, ring, sizeof ring);
    must(i >= 0, "no connection is free");
    hk_ip_conn_t *c = &h.conn[i];
    uint64_t count = 0;
    bool open = true, inside = any(4);
    if (inside) {  // as if it had passed pair-verify, with the keys 0
        c->session.pairing = any(2);
        hk_secure(&c->session);
        secured++;
    }
    for (int round = 0; open && round < 8; round++) {
        uint32_t bytes = request(plain, PLAIN / 2), at = 0;
        if (!any(4))
            bytes += request(plain + bytes, PLAIN / 2);
        const uint8_t *from = plain;
        if (inside) {
            bytes = frames(sent, plain, bytes, c->session.keys.write, &count);
            from = sent;
        }
        for (int step = 0; open && step < 60; step++) {
            const uint8_t *data;
            uint32_t n = 1 + any(600);
            n = n < bytes - at ? n : bytes - at;
            uint8_t *piece = exact(from + at, n);
            at += hk_ip_rx(&h, i, piece, n);
            free(piece);
            uint32_t out = hk_ip_tx(&h, i, now, &data);
            must(out <= HK_IP_SEND, "sends too much");
            parts += out > 0;
            hk_work(&h.hk, now);
            if (hk_store_waits(&h.hk) && any(4))  // sometimes late
                hk_store_result(&h.hk, h.hk.store_wanted, !any(5), now);
            now += any(50);
            if (!any(10))
                hk_set(&h.hk, any(9), (hk_value_t){.i = any(2)});
            open = hk_ip_poll(&h, i, now) == HTTP_GO;
        }
    }
    hk_ip_close(&h, i);
}

int main(int count, char **arguments) {
    if (count < 3)
        return 2;
    state = atoi(arguments[1]) | 1;
    hk_table_t table;
    hk_store_t store = {0};
    must(!homekit_table(&accessory, &table), "table");
    must(hk_start(&h.hk, &table, &store, "1", 1), "start");
    time_t end = time(NULL) + atoi(arguments[2]);
    uint32_t rounds = 0;
    for (; time(NULL) < end; rounds++) {
        for (int i = 0; i < 2000; i++) {
            fuzz_tlv();
            fuzz_json();
            fuzz_float();
        }
        // Two pairings, so that the ones inside have something to do; not always, so that
        // pair-setup goes on too
        memset(h.hk.store.pairings, 0, sizeof h.hk.store.pairings);
        for (uint32_t i = 0; any(3) && i < 2; i++)
            h.hk.store.pairings[i] = (hk_pairing_t){.id = {'a' + i}, .id_bytes = 1, .admin = !i};
        for (int i = 0; i < 20; i++)
            fuzz_connection();
    }
    printf("%u of each value, %u connections (%u secured), %u parts sent\n", rounds * 2000,
           rounds * 20, secured, parts);
}
