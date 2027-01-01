// SPDX-License-Identifier: MIT
#include "hk_ip.h"
#include <string.h>
#include "hk_json.h"
#include "monocypher.h"

enum { LENGTH = 2, TAG = 16 };  // around each frame

enum { AID = 1 };  // the only accessory

static const char json_type[] = "application/hap+json", tlv_type[] = "application/pairing+tlv8";

// ---- Frames -------------------------------------------------------------------------------------

static void start_aead(crypto_aead_ctx *a, const uint8_t key[32], uint64_t count) {
    uint8_t nonce[12] = {0};
    for (int i = 0; i < 8; i++)
        nonce[4 + i] = count >> 8 * i;
    crypto_aead_init_ietf(a, key, nonce);
}

static uint8_t *place(hk_ip_conn_t *c, uint32_t at) {
    return (uint8_t *)&c->ring.data[at & (c->ring.size - 1)];
}

static uint32_t room(const hk_ip_conn_t *c) {
    return c->ring.size - (c->ring.end + c->sealed - c->read);
}

// HTTP takes the raw bytes, which may move the end of them back
static void http_rx(hk_ip_conn_t *c) {
    uint32_t from = c->ring.end;
    http_conn_rx(&c->http, &c->ring);
    for (uint32_t i = 0; c->ring.end != from && i < c->sealed; i++)
        *place(c, c->ring.end + i) = *place(c, from + i);
}

static void open_frames(hk_ip_t *h, hk_ip_conn_t *c) {
    while (!c->broken && c->sealed >= LENGTH) {
        uint32_t at = c->ring.end, bytes = *place(c, at) | *place(c, at + 1) << 8,
                 whole = LENGTH + bytes + TAG;
        if (!bytes || bytes > HK_IP_PLAIN) {
            c->broken = true;
            return;
        }
        if (c->sealed < whole) {
            // It will never fit, unless a request before it goes away
            c->broken = !http_conn_received(&c->http) && whole > c->ring.size - (at - c->read);
            return;
        }
        for (uint32_t i = 0; i < whole; i++)
            h->scratch[i] = *place(c, at + i);
        crypto_aead_ctx a;
        uint8_t *text = h->scratch + LENGTH;
        start_aead(&a, c->session.keys.write, c->frames_in++);
        c->broken = crypto_aead_read(&a, text, text + bytes, h->scratch, LENGTH, text, bytes);
        crypto_wipe(&a, sizeof a);
        if (c->broken)
            return;
        c->sealed -= whole;
        for (uint32_t i = 0; i < bytes; i++)
            *place(c, at + i) = text[i];
        for (uint32_t i = 0; i < c->sealed; i++)
            *place(c, at + bytes + i) = *place(c, at + whole + i);
        c->ring.end += bytes;
        http_rx(c);
    }
}

uint32_t hk_ip_room(const hk_ip_t *h, int i) {
    return room(&h->conn[i]);
}

uint32_t hk_ip_rx(hk_ip_t *h, int i, const void *data, uint32_t bytes) {
    hk_ip_conn_t *c = &h->conn[i];
    uint32_t taken = 0;
    while (!c->broken && taken < bytes) {
        uint32_t n = bytes - taken < room(c) ? bytes - taken : room(c);
        if (!n)
            break;
        for (uint32_t k = 0; k < n; k++)
            *place(c, c->ring.end + c->sealed + k) = ((const uint8_t *)data)[taken + k];
        taken += n;
        if (c->session.secured) {
            c->sealed += n;
            open_frames(h, c);
        } else {
            c->ring.end += n;
            http_rx(c);
        }
    }
    return taken;
}

// Controllers do not wait for a reply after their end, so whoever is in the middle of something is
// gone
void hk_ip_rx_end(hk_ip_t *h, int i) {
    hk_ip_conn_t *c = &h->conn[i];
    if (http_conn_idle(&c->http) && !c->sealed)
        http_conn_rx_end(&c->http);
    else
        c->broken = true;
}

static uint32_t seal_frame(hk_ip_t *h, hk_ip_conn_t *c, uint32_t bytes) {
    crypto_aead_ctx a;
    uint8_t *text = h->frame + LENGTH;
    h->frame[0] = bytes;
    h->frame[1] = bytes >> 8;
    start_aead(&a, c->session.keys.read, c->frames_out++);
    crypto_aead_write(&a, text, text + bytes, h->frame, LENGTH, text, bytes);
    crypto_wipe(&a, sizeof a);
    return LENGTH + bytes + TAG;
}

// ---- Values in JSON -----------------------------------------------------------------------------

static void put_member(hk_out_t *o, const char *name, int32_t v) {
    hk_text(o, name);
    hk_number(o, v);
}

static void put_value(hk_out_t *o, const hk_table_t *t, const hk_characteristic_t *c,
                      hk_value_t v) {
    switch (c->format) {
    case HK_BOOL:
        hk_text(o, v.i ? "true" : "false");
        break;
    case HK_FLOAT:
        json_put_float(o, v.f);
        break;
    case HK_STRING:
        json_put_text(o, t->text + v.text);
        break;
    case HK_UINT32:
        if (v.i < 0) {  // over 2^31
            hk_number(o, (uint32_t)v.i / 10);
            hk_number(o, (uint32_t)v.i % 10);
            break;
        }
        // fall through
    default:
        hk_number(o, v.i);
    }
}

static void put_current(hk_out_t *o, const hk_table_t *t, const hk_characteristic_t *c) {
    hk_text(o, ",\"value\":");
    if (c->permissions & HK_EVENT_ONLY)
        hk_text(o, "null");
    else
        put_value(o, t, c, c->value);
}

static void put_type(hk_out_t *o, uint32_t type) {
    hk_text(o, ",\"type\":\"");
    for (int shift = 12, begun = 0; shift >= 0; shift -= 4) {
        uint32_t digit = type >> shift & 15;
        begun |= digit || !shift;
        if (begun)
            hk_put(o, &"0123456789ABCDEF"[digit], 1);
    }
    hk_text(o, "\"");
}

static void put_permissions(hk_out_t *o, uint32_t permissions) {
    static const char names[][6] = {",\"pr\"", ",\"pw\"", ",\"ev\"", ",\"tw\"", ",\"hd\""};
    bool first = true;
    hk_text(o, ",\"perms\":[");
    for (int i = 0; i < 5; i++)
        if (permissions >> i & 1) {
            hk_put(o, names[i] + first, 5 - first);
            first = false;
        }
    hk_text(o, "]");
}

static void put_meta(hk_out_t *o, const hk_table_t *t, const hk_characteristic_t *c) {
    static const char *const formats[] = {"bool", "uint8", "uint16", "uint32",
                                          "int",  "float", "string"};
    static const char *const units[] = {NULL,         "celsius", "percentage",
                                        "arcdegrees", "lux",     "seconds"};
    hk_text(o, ",\"format\":\"");
    hk_text(o, formats[c->format]);
    hk_text(o, "\"");
    if (c->unit) {
        hk_text(o, ",\"unit\":\"");
        hk_text(o, units[c->unit]);
        hk_text(o, "\"");
    }
    if (!c->limited)
        return;
    hk_text(o, ",\"minValue\":");
    put_value(o, t, c, c->min);
    hk_text(o, ",\"maxValue\":");
    put_value(o, t, c, c->max);
    if (c->step.i) {
        hk_text(o, ",\"minStep\":");
        put_value(o, t, c, c->step);
    }
}

// Writes an item whole or not at all. True = it was written
static bool keep(hk_out_t *o, uint32_t start) {
    if (!o->full)
        return true;
    o->n = start;
    o->full = false;
    return false;
}

// ---- Requests -----------------------------------------------------------------------------------

enum { REPLY_WHOLE, REPLY_ACCESSORIES, REPLY_READ, REPLY_WRITTEN, REPLY_PAIRINGS };  // c->reply

typedef struct {
    int status;  // 0 = not yet
    const char *type;
    bool whole;  // `o` has all of the body
} answer_t;

static hk_in_t head_of(hk_ip_conn_t *c) {
    return (hk_in_t){place(c, 0), c->ring.size - 1, c->read, c->read + c->http.in.head_out};
}

static hk_in_t body_of(hk_ip_conn_t *c) {
    return (hk_in_t){place(c, 0), c->ring.size - 1, c->read + c->http.in.head_out, c->ring.out};
}

static void skip_text(hk_in_t *in) {
    while (in->data[in->at++ & in->mask]) {
    }
}

static bool text_is(const hk_in_t *in, const char *text) {
    uint32_t i = 0;
    while (hk_peek(in, i) == (uint8_t)text[i])
        if (!text[i++])
            return true;
    return false;
}

static answer_t empty(int status) {
    return (answer_t){.status = status, .whole = true};
}

static answer_t only_status(hk_out_t *o, int status, int code) {
    o->n = 0;
    put_member(o, "{\"status\":", code);
    hk_text(o, "}");
    return (answer_t){.status = status, .type = json_type, .whole = true};
}

// -- /accessories

static bool more_accessories(hk_ip_t *h, hk_ip_conn_t *c, hk_out_t *o) {
    const hk_table_t *t = &h->hk.table;
    for (; c->next < t->characteristics; c->next++) {
        uint32_t i = c->next, start = o->n, first = 0, service = 0;
        while (i >= first + t->service[service].count)
            first += t->service[service++].count;
        const hk_characteristic_t *x = &t->characteristic[i];
        uint32_t iid = hk_characteristic_iid(&h->hk, i);
        if (!i) {
            put_member(o, "{\"accessories\":[{\"aid\":", AID);
            hk_text(o, ",\"services\":[");
        }
        if (i == first) {
            put_member(o, i ? ",{\"iid\":" : "{\"iid\":", iid - 1);
            put_type(o, t->service[service].type);
            hk_text(o, t->service[service].primary ? ",\"primary\":true" : "");
            hk_text(o, ",\"characteristics\":[");
        }
        put_member(o, i == first ? "{\"iid\":" : ",{\"iid\":", iid);
        put_type(o, x->type);
        put_permissions(o, x->permissions);
        put_meta(o, t, x);
        if (x->permissions & HK_READ)
            put_current(o, t, x);
        hk_text(o, i + 1 == first + t->service[service].count ? "}]}" : "}");
        if (i + 1 == t->characteristics)
            hk_text(o, "]}]}");
        if (!keep(o, start))
            return false;
    }
    return true;
}

// -- GET /characteristics

// Where the value of a name in the query starts. False = there is none
static bool find_in_query(hk_in_t *in, const char *name) {
    for (;;) {
        uint32_t i = 0;
        while (name[i] && hk_peek(in, i) == (uint8_t)name[i])
            i++;
        if (!name[i] && hk_peek(in, i) == '=') {
            in->at += i + 1;
            return true;
        }
        uint8_t ch;
        while ((ch = hk_peek(in, 0)) && ch != '&')
            in->at++;
        if (!ch)
            return false;
        in->at++;
    }
}

static bool query_flag(hk_in_t in, const char *name) {
    return find_in_query(&in, name) && hk_peek(&in, 0) == '1';
}

static bool read_number(hk_in_t *in, uint32_t *n) {
    uint32_t digits = 0;
    for (*n = 0; hk_peek(in, 0) >= '0' && hk_peek(in, 0) <= '9'; in->at++, digits++) {
        if (*n > (UINT32_MAX - 9) / 10)
            return false;
        *n = *n * 10 + hk_peek(in, 0) - '0';
    }
    return digits;
}

static bool read_id(hk_in_t *in, uint32_t *aid, uint32_t *iid) {
    return read_number(in, aid) && hk_peek(in, 0) == '.' && (in->at++, read_number(in, iid));
}

static int readable(const hk_t *hk, uint32_t aid, uint32_t iid, int *i) {
    *i = aid == AID ? hk_find(hk, iid) : -1;
    return *i < 0                                               ? HK_E_NOT_FOUND
           : hk->table.characteristic[*i].permissions & HK_READ ? HK_OK
                                                                : HK_E_WRITE_ONLY;
}

static void put_iid(hk_out_t *o, bool first, uint32_t aid, uint32_t iid) {
    hk_value_t a = {.i = aid}, b = {.i = iid};
    const hk_characteristic_t number = {.format = HK_UINT32};
    hk_text(o, first ? "{\"characteristics\":[{\"aid\":" : ",{\"aid\":");
    put_value(o, NULL, &number, a);
    hk_text(o, ",\"iid\":");
    put_value(o, NULL, &number, b);
}

// c->next: the place in the query, of which there is at least the "id="
static bool more_read(hk_ip_t *h, hk_ip_conn_t *c, hk_out_t *o) {
    const hk_table_t *t = &h->hk.table;
    hk_in_t query = head_of(c), ids;
    skip_text(&query);
    skip_text(&query);
    ids = query;
    find_in_query(&ids, "id");
    uint32_t begin = ids.at;
    for (ids.at += c->next;; ids.at++) {
        uint32_t aid, iid, start = o->n;
        int i, status;
        c->next = ids.at - begin;
        read_id(&ids, &aid, &iid);  // it was checked before
        status = readable(&h->hk, aid, iid, &i);
        put_iid(o, !c->next, aid, iid);
        if (!status) {
            const hk_characteristic_t *x = &t->characteristic[i];
            put_current(o, t, x);
            if (query_flag(query, "meta"))
                put_meta(o, t, x);
            if (query_flag(query, "perms"))
                put_permissions(o, x->permissions);
            if (query_flag(query, "type"))
                put_type(o, x->type);
            if (query_flag(query, "ev"))
                hk_text(o, c->session.events >> i & 1 ? ",\"ev\":true" : ",\"ev\":false");
        }
        if (c->status[0])
            put_member(o, ",\"status\":", status);
        hk_text(o, "}");
        bool last = hk_peek(&ids, 0) != ',';
        if (last)
            hk_text(o, "]}");
        if (!keep(o, start))
            return false;
        if (last)
            return true;
    }
}

static answer_t start_read(hk_ip_t *h, hk_ip_conn_t *c, hk_in_t ids) {
    uint32_t aid, iid;
    int i;
    if (!find_in_query(&ids, "id"))
        return empty(400);
    c->status[0] = 0;  // 1 = one of them has an error, then all get a status
    for (;; ids.at++) {
        if (!read_id(&ids, &aid, &iid))
            return empty(400);
        if (readable(&h->hk, aid, iid, &i))
            c->status[0] = 1;
        if (hk_peek(&ids, 0) != ',')
            break;
    }
    if (hk_peek(&ids, 0) && hk_peek(&ids, 0) != '&')
        return empty(400);
    c->reply = REPLY_READ;
    return (answer_t){.status = c->status[0] ? 207 : 200, .type = json_type};
}

// -- PUT /characteristics

typedef struct {
    uint64_t aid, iid;
    bool has_id, has_value, has_events, events, wants_reply;
    json_value_t value;
} write_t;

static bool to_bool(const json_value_t *v, bool *to) {
    uint64_t n;
    bool good = (v->kind == JSON_BOOL || v->kind == JSON_NUMBER) && json_to_uint(v, &n) && n <= 1;
    *to = good && n;
    return good;
}

static bool read_write(json_in_t *j, write_t *w) {
    char key[8];
    bool first = true, good = true, has_aid = false, has_iid = false;
    json_value_t v;
    *w = (write_t){0};
    if (!json_open(j, '{'))
        return false;
    while (json_next(j, &first, key, sizeof key) && json_value(j, &v)) {
        if (!strcmp(key, "aid"))
            has_aid = json_to_uint(&v, &w->aid);
        else if (!strcmp(key, "iid"))
            has_iid = json_to_uint(&v, &w->iid);
        else if (!strcmp(key, "ev"))
            good &= w->has_events = to_bool(&v, &w->events);
        else if (!strcmp(key, "r"))
            good &= to_bool(&v, &w->wants_reply);
        else if (!strcmp(key, "value")) {
            w->has_value = true;
            w->value = v;
        }
    }
    return !j->bad && good && has_aid && has_iid;
}

// Goes through a request to write. each: called for every item, or NULL to check only
typedef void (*write_fn)(hk_ip_t *h, hk_ip_conn_t *c, uint32_t number, const write_t *w, void *arg);

static bool each_write(hk_ip_t *h, hk_ip_conn_t *c, write_fn each, void *arg, uint32_t *count,
                       bool *has_id, uint64_t *id) {
    json_in_t j = {.in = body_of(c)};
    char key[20];
    bool first = true, list = false;
    json_value_t v;
    write_t w;
    *count = 0;
    *has_id = false;
    if (!json_open(&j, '{'))
        return false;
    while (json_next(&j, &first, key, sizeof key)) {
        if (!strcmp(key, "characteristics")) {
            bool first_item = true;
            if (list || !json_open(&j, '['))
                return false;
            list = true;
            while (json_next(&j, &first_item, NULL, 0)) {
                if (!read_write(&j, &w) || *count == HK_IP_ITEMS)
                    return false;
                if (each)
                    each(h, c, *count, &w, arg);
                ++*count;
            }
        } else if (json_value(&j, &v) && !strcmp(key, "pid")) {
            *has_id = json_to_uint(&v, id);
            if (!*has_id)
                return false;
        }
    }
    return json_end(&j) && list;
}

static int to_value(const hk_characteristic_t *c, const json_value_t *v, hk_value_t *to) {
    uint64_t n;
    bool b, good;
    switch (c->format) {
    case HK_BOOL:
        good = to_bool(v, &b);
        to->i = b;
        break;
    case HK_FLOAT:
        good = v->kind == JSON_NUMBER && json_to_float(v, &to->f);
        break;
    case HK_INT:
        good = v->kind == JSON_NUMBER && json_to_int(v, &to->i);
        break;
    case HK_STRING:
        return HK_E_READ_ONLY;
    default:
        good = json_to_uint(v, &n) && n <= UINT32_MAX;  // true is 1: some controllers send that
        if (good && c->format != HK_UINT32 && n > INT32_MAX)
            good = false;
        to->i = (uint32_t)n;
    }
    return good ? HK_OK : HK_E_VALUE;
}

typedef struct {
    bool timed, refused, errors, replies;
} writing_t;

static void do_write(hk_ip_t *h, hk_ip_conn_t *c, uint32_t number, const write_t *w, void *arg) {
    writing_t *all = arg;
    int status = HK_OK, i = w->aid == AID && w->iid <= UINT32_MAX ? hk_find(&h->hk, w->iid) : -1;
    hk_value_t v;
    if (i < 0)
        status = HK_E_NOT_FOUND;
    else if (all->refused || (!w->has_value && !w->has_events))
        status = HK_E_VALUE;
    if (!status && w->has_events)
        status = hk_subscribe(&h->hk, &c->session, i, w->events);
    if (!status && w->has_value) {
        const hk_characteristic_t *x = &h->hk.table.characteristic[i];
        status = x->permissions & HK_WRITE ? to_value(x, &w->value, &v) : HK_E_READ_ONLY;
        if (!status)
            status = hk_write(&h->hk, &c->session, i, v, all->timed);
    }
    c->status[number] = status ? -70400 - status : 0;
    all->errors |= status;
    all->replies |= w->wants_reply;
}

typedef struct {
    hk_out_t *o;
    bool full;
} listing_t;

static void put_written(hk_ip_t *h, hk_ip_conn_t *c, uint32_t number, const write_t *w, void *arg) {
    listing_t *l = arg;
    uint32_t start = l->o->n;
    if (number != c->next || l->full)
        return;
    int status = c->status[number] ? -70400 - c->status[number] : HK_OK;
    put_iid(l->o, !number, w->aid <= UINT32_MAX ? w->aid : 0, w->iid <= UINT32_MAX ? w->iid : 0);
    put_member(l->o, ",\"status\":", status);
    if (!status && w->wants_reply) {
        const hk_table_t *t = &h->hk.table;
        put_current(l->o, t, &t->characteristic[hk_find(&h->hk, w->iid)]);
    }
    hk_text(l->o, "}");
    l->full = !keep(l->o, start);
    c->next += !l->full;
}

static bool more_written(hk_ip_t *h, hk_ip_conn_t *c, hk_out_t *o) {
    listing_t l = {.o = o};
    uint32_t count;
    bool has_id;
    uint64_t id;
    each_write(h, c, put_written, &l, &count, &has_id, &id);
    if (c->next < count)
        return false;
    uint32_t start = o->n;
    hk_text(o, count ? "]}" : "{\"characteristics\":[]}");
    return keep(o, start);
}

static answer_t start_write(hk_ip_t *h, hk_ip_conn_t *c, uint32_t now) {
    uint32_t count;
    bool has_id;
    uint64_t id;
    writing_t all = {0};
    if (!each_write(h, c, NULL, NULL, &count, &has_id,
                    &id))  // a mistake at its end must not leave half of it done
        return empty(400);
    if (has_id) {
        all.timed = c->prepared && id == c->prepared_id && now - c->prepared_at <= c->prepared_ms;
        all.refused = !all.timed;
        c->prepared = false;
    }
    each_write(h, c, do_write, &all, &count, &has_id, &id);
    if (!all.errors && !all.replies)
        return empty(204);
    c->reply = REPLY_WRITTEN;
    return (answer_t){.status = 207, .type = json_type};
}

static answer_t prepare(hk_ip_conn_t *c, hk_out_t *o, uint32_t now) {
    json_in_t j = {.in = body_of(c)};
    json_value_t v;
    char key[4];
    bool first = true, has_ttl = false, has_id = false;
    uint64_t ttl = 0, id = 0;
    if (json_open(&j, '{'))
        while (json_next(&j, &first, key, sizeof key) && json_value(&j, &v)) {
            if (!strcmp(key, "ttl"))
                has_ttl = json_to_uint(&v, &ttl);
            else if (!strcmp(key, "pid"))
                has_id = json_to_uint(&v, &id);
        }
    if (!json_end(&j) || !has_ttl || !has_id || ttl > INT32_MAX)
        return empty(400);
    c->prepared = true;
    c->prepared_id = id;
    c->prepared_at = now;
    c->prepared_ms = ttl;
    return only_status(o, 200, HK_OK);
}

// -- All

static answer_t pairing(hk_ip_t *h, hk_ip_conn_t *c, hk_in_t path, hk_out_t *o, uint32_t now) {
    hk_in_t in = body_of(c);
    hk_result_t r;
    c->reply = REPLY_WHOLE;
    if (text_is(&path, "/pair-setup"))
        r = hk_pair_setup(&h->hk, &c->session, in, o, now);
    else if (text_is(&path, "/pair-verify"))
        r = hk_pair_verify(&h->hk, &c->session, in, o);
    else {
        r = hk_pairings(&h->hk, &c->session, in, o, &c->next);
        c->reply = REPLY_PAIRINGS;
    }
    if (r == HK_WAIT)
        return (answer_t){0};
    if (r == HK_BAD)
        return empty(400);
    return (answer_t){
        .status = 200, .type = tlv_type, .whole = c->reply == REPLY_WHOLE || !c->next};
}

static answer_t handle(hk_ip_t *h, hk_ip_conn_t *c, hk_out_t *o, uint32_t now) {
    hk_in_t method = head_of(c), path = method, query;
    skip_text(&path);
    query = path;
    skip_text(&query);
    bool get = text_is(&method, "GET"), put = text_is(&method, "PUT"),
         post = text_is(&method, "POST");
    bool secured = c->session.secured;
    if (text_is(&path, "/pair-setup") || text_is(&path, "/pair-verify"))
        return post ? pairing(h, c, path, o, now) : empty(405);
    if (text_is(&path, "/identify")) {
        if (!post)
            return empty(405);
        if (hk_paired(&h->hk))
            return only_status(o, 400, HK_E_PRIVILEGES);
        h->hk.news |= HK_NEWS_IDENTIFY;
        return empty(204);
    }
    if (!secured)
        return only_status(o, 470, HK_E_PRIVILEGES);  // also for paths that do not exist
    if (text_is(&path, "/pairings"))
        return post ? pairing(h, c, path, o, now) : empty(405);
    if (c->session.doomed)
        return only_status(o, 470, HK_E_PRIVILEGES);
    if (text_is(&path, "/accessories")) {
        c->reply = REPLY_ACCESSORIES;
        return get ? (answer_t){.status = 200, .type = json_type} : empty(405);
    }
    if (text_is(&path, "/characteristics"))
        return get ? start_read(h, c, query) : put ? start_write(h, c, now) : empty(405);
    if (text_is(&path, "/prepare"))
        return put ? prepare(c, o, now) : empty(405);
    return empty(404);
}

static bool more(hk_ip_t *h, hk_ip_conn_t *c, hk_out_t *o) {  // true = that was the last of it
    switch (c->reply) {
    case REPLY_ACCESSORIES:
        return more_accessories(h, c, o);
    case REPLY_READ:
        return more_read(h, c, o);
    case REPLY_WRITTEN:
        return more_written(h, c, o);
    default:  // REPLY_PAIRINGS
        hk_pairings(&h->hk, &c->session, body_of(c), o, &c->next);
        return !c->next;
    }
}

// ---- Sending ------------------------------------------------------------------------------------

static void finish_request(hk_ip_conn_t *c) {
    http_conn_end(&c->http);
    http_conn_close(&c->http);
    c->read = c->ring.out;
    c->busy = c->answered = false;
    if (!hk_verified(&c->session))
        return;
    hk_secure(&c->session);
    c->broken = c->ring.in != c->ring.end;  // it may not send before it has the reply
}

static uint32_t put_event(hk_ip_t *h, hk_ip_conn_t *c, hk_out_t *o, uint8_t *to) {
    const hk_table_t *t = &h->hk.table;
    hk_out_t head = {.data = to, .size = HK_IP_PLAIN};
    bool first = true;
    for (int i = 0; i < t->characteristics; i++) {
        uint32_t start = o->n;
        if (!(c->session.news >> i & 1))
            continue;
        put_iid(o, first, AID, hk_characteristic_iid(&h->hk, i));
        hk_text(o, ",\"value\":");
        put_value(o, t, &t->characteristic[i], t->characteristic[i].value);
        hk_text(o, "}");
        o->full |= o->size - o->n < 2;  // for the end of the list
        if (!keep(o, start))
            break;  // the rest next time
        first = false;
        c->session.news &= ~(1ull << i);
    }
    hk_text(o, "]}");
    hk_text(&head, "EVENT/1.0 200 OK\r\nContent-Type: ");
    hk_text(&head, json_type);
    put_member(&head, "\r\nContent-Length: ", o->n);
    hk_text(&head, "\r\n\r\n");
    hk_put(&head, o->data, o->n);
    return head.n;
}

static bool event_due(const hk_ip_t *h, const hk_ip_conn_t *c, uint32_t now) {
    if (!c->session.secured || !c->session.news || c->session.doomed)
        return false;
    for (int i = 0; i < h->hk.table.characteristics; i++)
        if (c->session.news >> i & 1 && h->hk.table.characteristic[i].permissions & HK_EVENT_ONLY)
            return true;
    return now - c->event_at >= HK_IP_EVENT_MS;
}

uint32_t hk_ip_tx(hk_ip_t *h, int i, uint32_t now, const uint8_t **data) {
    hk_ip_conn_t *c = &h->conn[i];
    http_conn_t *http = &c->http;
    uint8_t *to = h->frame + LENGTH;
    uint32_t n = 0;
    bool secured = c->session.secured, last = true;
    // The content type goes right before the body, as HTTP wants it
    uint8_t *from = h->scratch + HK_IP_BODY_START;
    hk_out_t o = {.data = from, .size = HK_IP_BODY};
    if (c->broken)
        return 0;
    if (!c->busy && http_conn_ready(http) && http_conn_received(http)) {
        http_conn_accept(http);
        c->busy = true;
        c->next = 0;
        c->since = now;
    }
    if (c->busy && !c->answered) {
        answer_t a = handle(h, c, &o, now);
        if (!a.status)
            return 0;
        last = a.whole || (c->reply != REPLY_PAIRINGS && more(h, c, &o));
        uint32_t type = a.type ? strlen(a.type) : 0;
        from -= type;
        memcpy(from, a.type ? a.type : "", type);
        if (http_conn_reply(http, a.status, last ? (int32_t)o.n : -1, type, 0)) {
            c->broken = true;
            return 0;
        }
        c->answered = true;
    } else if (c->busy) {
        last = more(h, c, &o);
        c->broken = !last && !o.n;  // an item that is larger than a frame
    } else if (http->in.phase == HTTP_IN_HEAD && !http->own_left && event_due(h, c, now)) {
        c->event_at = now;
        n = put_event(h, c, &o, to);
        o.n = 0;
    }
    if (c->busy && last)
        http_conn_end(http);
    uint32_t left = o.data + o.n - from;
    for (http_piece_t p; (p = http_conn_tx(http, left)).kind != HTTP_PIECE_NONE;) {
        bool own = p.kind == HTTP_PIECE_OWN;
        if (p.kind != HTTP_PIECE_DROP) {
            memcpy(to + n, own ? (const uint8_t *)p.data : from, p.bytes);
            n += p.bytes;
        }
        if (!own) {
            from += p.bytes;
            left -= p.bytes;
        }
        http_conn_tx_done(http, p.bytes);
    }
    if (c->busy && last)
        finish_request(c);
    *data = secured ? h->frame : to;
    return n && secured ? seal_frame(h, c, n) : n;
}

// ---- Connections --------------------------------------------------------------------------------

int hk_ip_open(hk_ip_t *h, uint32_t now, uint8_t *ring, uint32_t bytes) {
    for (int i = 0; i < HK_SESSIONS; i++) {
        hk_ip_conn_t *c = &h->conn[i];
        if (c->open)
            continue;
        memset(c, 0, sizeof *c);
        if (!hk_session_open(&h->hk, &c->session))
            return -1;
        c->open = true;
        c->since = now;
        c->event_at = now - HK_IP_EVENT_MS;
        c->ring = (http_ring_t){.data = (char *)ring, .size = bytes};
        http_conn_serve(&c->http, now);
        return i;
    }
    return -1;
}

int hk_ip_dispensable(const hk_ip_t *h) {
    int found = -1;
    for (int i = 0; i < HK_SESSIONS; i++) {
        const hk_ip_conn_t *c = &h->conn[i];
        if (!c->open || c->session.secured || h->hk.pairing == &c->session)
            continue;
        if (found < 0 || (int32_t)(c->since - h->conn[found].since) < 0)
            found = i;
    }
    return found;
}

http_want_t hk_ip_poll(hk_ip_t *h, int i, uint32_t now) {
    hk_ip_conn_t *c = &h->conn[i];
    http_conn_t *http = &c->http;
    if (c->broken)
        return HTTP_RESET;
    if (c->session.doomed && !c->busy)
        return HTTP_CLOSE;
    // HTTP would close a silent connection soon, but here they stay for days
    bool idle = http_conn_idle(http) && !http->peer_ended;
    http_want_t want = http_conn_poll(http, idle ? http->since : now, room(c));
    if (want != HTTP_GO)
        return want;
    if (!c->busy) {  // maybe the next request is here already
        http_rx(c);
        open_frames(h, c);
    }
    if (!c->busy && !http_conn_received(http) && !room(c))
        c->broken = true;  // a request that is too long
    bool silent = idle && !c->session.secured && h->hk.pairing != &c->session &&
                  now - c->since >= HK_IP_SILENT_MS;
    return c->broken ? HTTP_RESET : silent ? HTTP_CLOSE : HTTP_GO;
}

void hk_ip_close(hk_ip_t *h, int i) {
    hk_session_close(&h->hk, &h->conn[i].session);
    h->conn[i].open = false;
}

// ---- Discovery ----------------------------------------------------------------------------------

uint32_t hk_ip_record(const hk_t *hk, uint32_t n, char text[HK_IP_RECORD]) {
    static const char letters[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    hk_out_t o = {.data = (uint8_t *)text, .size = HK_IP_RECORD - 1};
    char id[HK_DEVICE_ID_TEXT], base64[9] = "";
    uint8_t hash[HK_SETUP_HASH + 2] = {0};  // filled up to 48 bits
    switch (n) {
    case 0:  // configuration number: changes with the table
        put_member(&o, "c#=", hk->store.configuration);
        break;
    case 1:  // features of pairing: none, so there is no proof of a certification
        hk_text(&o, "ff=0");
        break;
    case 2:
        hk_device_id(hk, id);
        hk_text(&o, "id=");
        hk_text(&o, id);
        break;
    case 3:
        hk_text(&o, "md=");
        hk_text(&o, hk->table.text + hk->table.model);
        break;
    case 4:  // protocol version
        hk_text(&o, "pv=1.1");
        break;
    case 5:  // state number, always 1 with TCP
        hk_text(&o, "s#=1");
        break;
    case 6:  // 1 = can be paired
        put_member(&o, "sf=", !hk_paired(hk));
        break;
    case 7:
        put_member(&o, "ci=", hk->table.category);
        break;
    case 8:  // tells which setup code belongs to it
        if (!hk_setup_hash(hk, hash))
            return 0;
        for (int i = 0; i < 6; i++) {
            uint32_t word = hash[i / 4 * 3] << 16 | hash[i / 4 * 3 + 1] << 8 | hash[i / 4 * 3 + 2];
            base64[i] = letters[word >> (18 - 6 * (i % 4)) & 63];
        }
        base64[6] = base64[7] = '=';
        hk_text(&o, "sh=");
        hk_text(&o, base64);
        break;
    default:
        return 0;
    }
    text[o.n] = 0;
    return o.n;
}
