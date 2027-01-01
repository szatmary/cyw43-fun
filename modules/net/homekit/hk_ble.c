// SPDX-License-Identifier: MIT
// Requests of hk_ble.h: a header, a body in TLV8, and a reply that the phone reads from the same
// characteristic. Both may come in parts.
#include "hk_ble.h"
#include <string.h>
#include "hk_keys.h"

enum { TAG = 16 };

enum { IDLE, RECEIVES, WORKS, REPLIES, CONTINUES };  // h->stage

enum {  // the first byte of each part
    CONTROL_REQUEST = 0x00,
    CONTROL_REPLY = 0x02,
    CONTROL_MORE = 0x80,
};

enum {  // requests
    READ_SIGNATURE = 1,
    WRITE,
    READ,
    TIMED_WRITE,
    EXECUTE_WRITE,
    READ_SERVICE,
    CONFIGURE,
    CONFIGURE_PROTOCOL,
};

enum {  // h->status
    GOOD = 0,
    UNSUPPORTED = 1,
    WRONG_NUMBER = 4,
    NOT_SECURED = 5,
    INVALID = 6,
};

enum {  // types in the bodies
    VALUE = 1,
    TYPE = 4,
    SERVICE_TYPE = 6,
    SERVICE_NUMBER = 7,
    TIME = 8,
    WITH_REPLY = 9,
    PROPERTIES = 10,
    FORMAT = 12,
    RANGE = 13,
    STEP = 14,
    SERVICE_PROPERTIES = 15,
    LINKED = 16,
};

enum {  // characteristics and a service with a part of their own
    IDENTIFY = 0x14,
    PAIR_SETUP = 0x4C,
    PAIR_VERIFY = 0x4E,
    PAIRINGS = 0x50,
    SIGNATURE = 0xA5,
    PROTOCOL = 0xA2,
};

const uint8_t hk_ble_service_number[16] = {0xd1, 0xa0, 0x83, 0x50, 0x00, 0xaa, 0xd3, 0x87,
                                           0x17, 0x48, 0x59, 0xa7, 0x5d, 0xe9, 0x04, 0xe6};
const uint8_t hk_ble_number[16] = {0x9a, 0x93, 0x96, 0xd7, 0xbd, 0x6a, 0xd9, 0xb5,
                                   0x16, 0x46, 0xd2, 0x81, 0xfe, 0xf0, 0x46, 0xdc};

void hk_ble_uuid(uint8_t uuid[16], uint16_t type) {
    static const uint8_t base[16] = {0x91, 0x52, 0x76, 0xbb, 0x26, 0x00, 0x00, 0x80,
                                     0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    memcpy(uuid, base, sizeof base);
    uuid[12] = type;
    uuid[13] = type >> 8;
}

// ---- Values -------------------------------------------------------------------------------------

static uint32_t size_of(const hk_characteristic_t *c) {  // 0 = depends on the value
    switch (c->format) {
    case HK_BOOL:
    case HK_UINT8:
        return 1;
    case HK_UINT16:
        return 2;
    case HK_UINT32:
    case HK_INT:
    case HK_FLOAT:
        return 4;
    }
    return 0;
}

uint32_t hk_ble_value(const hk_t *hk, uint32_t i, uint8_t *to) {
    const hk_characteristic_t *c = &hk->table.characteristic[i];
    uint32_t n = size_of(c);
    if (c->format == HK_STRING) {
        n = strlen(hk->table.text + c->value.text);
        memcpy(to, hk->table.text + c->value.text, n);
    } else {
        memcpy(to, &c->value, n);
    }
    return n;
}

static void put_value(hk_ble_t *h) {
    uint8_t value[HK_TEXT_MAX];
    hk_tlv_put(&h->out, VALUE, value, hk_ble_value(&h->hk, h->at, value));
}

// ---- Descriptions -------------------------------------------------------------------------------

static uint32_t properties_of(const hk_characteristic_t *c) {
    uint32_t p = c->permissions, open = p & HK_OPEN;
    return (p & HK_READ ? open ? 0x01 : 0x10 : 0) | (p & HK_WRITE ? open ? 0x02 : 0x20 : 0) |
           (p & HK_TIMED ? 0x08 : 0) | (p & HK_HIDDEN ? 0x40 : 0) |
           (p & HK_NOTIFY ? 0x380 : 0);  // events with, without a connection, and in broadcasts
}

static void put_two(hk_out_t *o, uint8_t type, uint32_t v) {
    hk_tlv_put(o, type, (uint8_t[2]){v, v >> 8}, 2);
}

static void put_signature(hk_ble_t *h) {
    static const uint8_t formats[] = {0x01, 0x04, 0x06, 0x08, 0x10, 0x14, 0x19, 0x1b, 0x1b};
    static const uint16_t units[] = {0x2700, 0x272f, 0x27ad, 0x2763, 0x2731, 0x2703};
    const hk_characteristic_t *c = &h->hk.table.characteristic[h->at];
    uint32_t service = hk_service_of(&h->hk, h->at), size = size_of(c);
    uint8_t uuid[16], range[8];
    hk_ble_uuid(uuid, c->type);
    hk_tlv_put(&h->out, TYPE, uuid, sizeof uuid);
    put_two(&h->out, SERVICE_NUMBER, hk_service_iid(&h->hk, service));
    hk_ble_uuid(uuid, h->hk.table.service[service].type);
    hk_tlv_put(&h->out, SERVICE_TYPE, uuid, sizeof uuid);
    put_two(&h->out, PROPERTIES, properties_of(c));
    uint8_t format[7] = {formats[c->format], 0, units[c->unit], units[c->unit] >> 8, 1, 0, 0};
    hk_tlv_put(&h->out, FORMAT, format, sizeof format);
    if (!c->limited || c->format == HK_BOOL)
        return;
    memcpy(range, &c->min, size);
    memcpy(range + size, &c->max, size);
    hk_tlv_put(&h->out, RANGE, range, 2 * size);
    if (c->format == HK_FLOAT ? c->step.f != 0 : c->step.i > 1)
        hk_tlv_put(&h->out, STEP, &c->step, size);
}

static void put_service(hk_ble_t *h) {
    uint32_t i = hk_service_of(&h->hk, h->at);
    const hk_service_t *s = &h->hk.table.service[i];
    bool right = h->iid == hk_service_iid(&h->hk, i);  // a wrong number gets empty properties
    put_two(&h->out, SERVICE_PROPERTIES,
            right ? (s->primary ? 1 : 0) | (s->type == PROTOCOL ? 4 : 0) : 0);
    hk_tlv_put(&h->out, LINKED, NULL, 0);
}

// ---- Pairing ------------------------------------------------------------------------------------

static bool pairs(uint16_t type) {
    return type == PAIR_SETUP || type == PAIR_VERIFY || type == PAIRINGS;
}

static void wrap(hk_ble_t *h) {  // the reply becomes the value of a reply
    uint32_t n = h->out.n, parts = n ? (n + 254) / 255 : 1;
    if (h->out.full || n + 2 * parts > sizeof h->reply) {
        h->status = INVALID;
        return;
    }
    for (uint32_t i = parts; i--;) {
        uint32_t bytes = n - i * 255 < 255 ? n - i * 255 : 255;
        uint8_t *to = h->reply + i * 257;
        memmove(to + 2, h->reply + i * 255, bytes);
        to[0] = VALUE;
        to[1] = bytes;
    }
    h->out.n = n + 2 * parts;
}

static bool pair(hk_ble_t *h, uint16_t type, uint32_t now) {  // false = again later
    int n = hk_tlv_get(hk_in(h->body, h->bytes), VALUE, h->value, sizeof h->value);
    hk_in_t in = hk_in(h->value, n < 0 ? 0 : n);
    if (n < 0 || hk_tlv_byte(hk_in(h->body, h->bytes), WITH_REPLY) != 1) {
        h->status = INVALID;  // a step without its reply leads nowhere
        return true;
    }
    hk_result_t r;
    do {
        r = type == PAIR_SETUP    ? hk_pair_setup(&h->hk, &h->session, in, &h->out, now)
            : type == PAIR_VERIFY ? hk_pair_verify(&h->hk, &h->session, in, &h->out)
                                  : hk_pairings(&h->hk, &h->session, in, &h->out, &h->next);
    } while (r == HK_DONE && h->next && h->out.n < HK_BLE_REPLY / 2);
    if (r == HK_WAIT)
        return false;
    if (r == HK_BAD || h->next)
        h->status = INVALID;
    else
        wrap(h);
    return true;
}

// ---- Requests -----------------------------------------------------------------------------------

static uint8_t may(const hk_ble_t *h, uint32_t permission) {
    const hk_characteristic_t *c = &h->hk.table.characteristic[h->at];
    if (!(c->permissions & permission))
        return UNSUPPORTED;
    bool open = c->permissions & HK_OPEN || (c->type == IDENTIFY && !hk_paired(&h->hk));
    return h->sealed || open ? GOOD : NOT_SECURED;
}

static uint8_t write_value(hk_ble_t *h, uint32_t now) {
    hk_in_t in = hk_in(h->body, h->bytes);
    hk_value_t v = {0};
    bool timed = h->opcode == EXECUTE_WRITE;
    uint32_t size = size_of(&h->hk.table.characteristic[h->at]);
    if (timed) {
        int tenths = hk_tlv_byte(in, TIME);
        if (tenths <= 0)
            return INVALID;
        if (now - h->timed_at > tenths * 100u)
            return UNSUPPORTED;
    }
    if (!size || hk_tlv_get(in, VALUE, &v, size) != (int)size)
        return INVALID;
    if (hk_write(&h->hk, &h->session, h->at, v, timed) != HK_OK)
        return INVALID;
    if (hk_tlv_byte(in, WITH_REPLY) == 1)
        put_value(h);
    return GOOD;
}

static bool is_signature(const hk_ble_t *h) {
    return h->hk.table.characteristic[h->at].type == SIGNATURE;
}

static bool is_protocol(const hk_ble_t *h) {
    return is_signature(h) && h->hk.table.service[hk_service_of(&h->hk, h->at)].type == PROTOCOL;
}

// False = again later
static bool handle(hk_ble_t *h, uint32_t now) {
    uint16_t type = h->hk.table.characteristic[h->at].type;
    hk_in_t in = hk_in(h->body, h->bytes);
    bool service = h->opcode == READ_SERVICE || h->opcode == CONFIGURE_PROTOCOL;
    uint32_t iid = service ? hk_service_iid(&h->hk, hk_service_of(&h->hk, h->at))
                           : hk_characteristic_iid(&h->hk, h->at);
    h->status = GOOD;
    if (h->too_long) {
        h->status = INVALID;
        return true;
    }
    if (h->opcode < READ_SIGNATURE || h->opcode > CONFIGURE_PROTOCOL) {
        h->status = UNSUPPORTED;
        return true;
    }
    if (h->iid != iid && h->opcode != READ_SERVICE) {
        h->status = WRONG_NUMBER;
        return true;
    }
    switch (h->opcode) {
    case READ_SIGNATURE:
        put_signature(h);
        break;
    case READ_SERVICE:
        if (is_signature(h))
            put_service(h);
        else
            h->status = UNSUPPORTED;
        break;
    case READ:
        h->status = pairs(type) ? INVALID : may(h, HK_READ);
        if (!h->status)
            put_value(h);
        break;
    case WRITE:
    case EXECUTE_WRITE:
        h->status = may(h, HK_WRITE);
        if (!h->status && pairs(type))
            return pair(h, type, now);
        if (!h->status)
            h->status = write_value(h, now);
        break;
    case TIMED_WRITE:
        h->timed = true;
        h->timed_at = now;
        break;
    case CONFIGURE:
        if (!h->sealed)
            h->status = UNSUPPORTED;
        else if (!hk_ble_configure(h, in, h->at, &h->out))
            h->status = INVALID;
        break;
    case CONFIGURE_PROTOCOL:
        if (!h->sealed || !is_protocol(h))
            h->status = UNSUPPORTED;
        else if (!hk_ble_configure_protocol(h, in, &h->out))
            h->status = INVALID;
        break;
    }
    return true;
}

static void work(hk_ble_t *h, uint32_t now) {
    if (h->stage != WORKS || !handle(h, now))
        return;
    if (h->status)
        h->out.n = 0;
    h->stage = REPLIES;
    h->done = 0;
}

static void end_request(hk_ble_t *h) {
    h->stage = IDLE;
    if (hk_verified(&h->session)) {
        hk_secure(&h->session);
        h->frames_in = h->frames_out = 0;
    }
    if (h->session.doomed)
        h->ending = true;
}

// ---- GATT ---------------------------------------------------------------------------------------

static bool refuse(hk_ble_t *h) {  // whoever does not keep to the protocol has to start again
    h->ending = true;
    return false;
}

static void open_session(hk_ble_t *h) {
    hk_session_open(&h->hk, &h->session);
    h->session.events = h->subscribed;
}

static void begin(hk_ble_t *h, uint32_t i, uint32_t now) {
    if (h->session.secured && h->hk.table.characteristic[i].permissions & HK_OPEN) {
        hk_session_close(&h->hk, &h->session);  // a new pairing ends the old session
        open_session(h);
    }
    h->sealed = h->session.secured;
    h->at = i;
    h->started_at = now;
}

static bool take_first(hk_ble_t *h, const uint8_t *data, uint32_t bytes) {
    if (bytes < 5 || bytes == 6 || data[0] != CONTROL_REQUEST)
        return false;
    uint32_t body = bytes > 6 ? data[5] | data[6] << 8 : 0, part = bytes > 6 ? bytes - 7 : 0;
    if (part > body || (h->timed && data[1] != EXECUTE_WRITE) ||
        (!h->timed && data[1] == EXECUTE_WRITE))
        return false;
    h->opcode = data[1];
    h->number = data[2];
    h->iid = data[3] | data[4] << 8;
    h->too_long = h->timed ? body != 0 : body > sizeof h->body;
    h->out = (hk_out_t){.data = h->reply, .size = sizeof h->reply};
    h->next = 0;
    h->stage = RECEIVES;
    if (h->timed) {  // the body is the one from before
        h->timed = false;
        h->done = h->bytes;
        return !body;
    }
    h->bytes = body;
    h->done = part;
    if (!h->too_long)
        memcpy(h->body, data + 7, part);
    return true;
}

static bool take_more(hk_ble_t *h, const uint8_t *data, uint32_t bytes) {
    if (bytes < 2 || data[0] != (CONTROL_MORE | CONTROL_REQUEST) || data[1] != h->number ||
        bytes - 2 > h->bytes - h->done)
        return false;
    if (!h->too_long)
        memcpy(h->body + h->done, data + 2, bytes - 2);
    h->done += bytes - 2;
    return true;
}

bool hk_ble_write(hk_ble_t *h, uint32_t i, const uint8_t *data, uint32_t bytes, uint32_t now) {
    bool fresh = h->stage == IDLE && !h->timed;
    if (!h->connected || h->ending)
        return false;
    if (fresh)
        begin(h, i, now);
    if (h->at != i || h->stage > RECEIVES)
        return refuse(h);
    h->active_at = now;
    if (h->sealed) {
        crypto_aead_ctx c;
        if (bytes < TAG || bytes > sizeof h->value)
            return refuse(h);
        bytes -= TAG;
        hk_aead_counted(&c, h->session.keys.write, h->frames_in++);
        bool bad = crypto_aead_read(&c, h->value, data + bytes, NULL, 0, data, bytes);
        crypto_wipe(&c, sizeof c);
        if (bad)
            return refuse(h);
        data = h->value;
    }
    if (!(h->stage == IDLE ? take_first(h, data, bytes) : take_more(h, data, bytes)))
        return refuse(h);
    if (h->done == h->bytes) {
        h->stage = WORKS;
        h->save_target = h->hk.store_saved;
    }
    return true;
}

int hk_ble_read(hk_ble_t *h, uint32_t i, uint8_t *to, uint32_t size, uint32_t now) {
    uint32_t head = 0, room = size < HK_BLE_VALUE ? size : HK_BLE_VALUE;
    if (!h->connected || h->ending || h->at != i || h->stage < WORKS)
        return HK_BLE_REFUSED;
    if (h->stage == WORKS || (int32_t)(h->hk.store_saved - h->save_target) < 0)
        return HK_BLE_LATER;
    room -= h->sealed ? TAG : 0;
    if (h->stage == REPLIES) {
        to[head++] = CONTROL_REPLY;
        to[head++] = h->number;
        to[head++] = h->status;
        if (h->out.n) {
            to[head++] = h->out.n;
            to[head++] = h->out.n >> 8;
        }
    } else {
        to[head++] = CONTROL_MORE | CONTROL_REPLY;
        to[head++] = h->number;
    }
    uint32_t left = h->out.n - h->done, part = left < room - head ? left : room - head;
    memcpy(to + head, h->reply + h->done, part);
    h->done += part;
    h->stage = CONTINUES;
    h->active_at = now;
    uint32_t n = head + part;
    if (h->sealed) {
        crypto_aead_ctx c;
        hk_aead_counted(&c, h->session.keys.read, h->frames_out++);
        crypto_aead_write(&c, to, to + n, NULL, 0, to, n);
        crypto_wipe(&c, sizeof c);
        n += TAG;
    }
    if (h->done == h->out.n)
        end_request(h);
    return n;
}

void hk_ble_start(hk_ble_t *h, uint32_t now) {
    h->state = h->hk.store.ble.state_limit ? h->hk.store.ble.state_limit : 1;
    h->fast = true;
    h->fast_until = now + HK_BLE_BOOT_MS;
}

void hk_ble_link(hk_ble_t *h, bool connected, uint32_t now) {
    if (h->connected)
        hk_session_close(&h->hk, &h->session);
    h->connected = connected;
    h->ending = h->ended = h->timed = h->counted = h->broadcasts = false;
    h->stage = IDLE;
    h->subscribed = 0;
    h->active_at = now;
    h->fast = !connected;
    h->fast_until = now + HK_BLE_NEWS_MS;
    if (connected)
        open_session(h);
}

void hk_ble_subscribed(hk_ble_t *h, uint32_t i, bool on) {
    if (h->connected && hk_subscribe(&h->hk, &h->session, i, on) == HK_OK)
        h->subscribed = h->session.events;
}

bool hk_ble_poll(hk_ble_t *h, uint32_t now) {
    work(h, now);
    hk_ble_changes(h, now);
    if (!h->connected)
        return false;
    bool busy = h->stage != IDLE || h->timed;
    uint32_t silent = now - h->active_at;
    if (h->ending) {
        bool now_ends = !h->ended && silent >= HK_BLE_ENDING_MS;
        h->ended |= now_ends;
        return now_ends;
    }
    if (busy ? now - h->started_at >= HK_BLE_REQUEST_MS
             : silent >= (h->session.secured ? HK_BLE_SILENT_MS : HK_BLE_REQUEST_MS))
        h->ending = true;
    return false;
}

// ---- Events -------------------------------------------------------------------------------------

int hk_ble_event(const hk_ble_t *h) {
    return h->connected && !h->ending && h->session.secured && h->session.news
               ? __builtin_ctzll(h->session.news)
               : -1;
}

void hk_ble_event_sent(hk_ble_t *h, uint32_t i) {
    h->session.news &= ~(1ull << i);
    hk_ble_state_up(h);
}
