// SPDX-License-Identifier: MIT
// What hk_ble.h sends without a connection: the advertisement, whose state number (GSN) goes up after
// changes, and encrypted values for the phones that have asked for them.
#include <string.h>
#include "hk_ble.h"
#include "hk_keys.h"

enum { STATE_STEP = 96, STATE_LEFT = 32 };  // so the flash is written once in 64 changes

enum { MAX = 65535, KEY_LASTS = 32767 };  // state numbers

enum { APPLE = 0x4c, REGULAR = 0x06, ENCRYPTED = 0x11 };

bool hk_ble_before(uint32_t now, uint32_t until) {
    return (int32_t)(until - now) > 0;
}

static uint16_t add_state(uint32_t state, uint32_t n) {  // 1 comes after 65535
    return (state + n - 1) % MAX + 1;
}

// ---- State number -------------------------------------------------------------------------------

static uint16_t states_between(uint32_t from, uint32_t to) {
    return (to + MAX - from) % MAX;
}

static void forget_key(hk_ble_t *h) {
    hk_ble_store_t *s = &h->hk.store.ble;
    s->key_until = 0;
    crypto_wipe(s->key, sizeof s->key);
    hk_store_changed(&h->hk);
}

void hk_ble_state_start(hk_ble_t *h) {
    hk_ble_store_t *s = &h->hk.store.ble;
    h->state = h->state_safe = s->state_limit ? s->state_limit : 1;
    h->limit_number = h->hk.store_wanted;
    if (s->key_until && states_between(h->state, s->key_until) >= KEY_LASTS)
        forget_key(h);  // the numbers left out by the restart were its last ones
}

// The phones compare the number with the one they know, and it is the nonce of the broadcasts. So it
// must not come back to an old one after a restart: the store has a limit, goes on from there, and
// the number never passes a limit that is not in the flash yet
bool hk_ble_state_ready(hk_ble_t *h) {
    hk_ble_store_t *s = &h->hk.store.ble;
    if ((int32_t)(h->hk.store_saved - h->limit_number) >= 0 && s->state_limit)
        h->state_safe = s->state_limit;
    if (!s->state_limit || (h->state_safe == s->state_limit &&
                            states_between(h->state, s->state_limit) <= STATE_LEFT)) {
        s->state_limit = add_state(h->state, STATE_STEP);
        h->limit_number = hk_store_changed(&h->hk);
    }
    return h->state != h->state_safe;
}

static void state_up(hk_ble_t *h) {
    if (h->state == h->hk.store.ble.key_until)
        forget_key(h);
    h->counted = true;
    h->state = add_state(h->state, 1);
}

void hk_ble_changes(hk_ble_t *h, uint32_t now) {
    hk_ble_store_t *s = &h->hk.store.ble;
    if (h->fast && !hk_ble_before(now, h->fast_until))
        h->fast = false;
    if (h->broadcasts && !hk_ble_before(now, h->broadcast_until)) {
        h->broadcasts = false;
        h->fast = true;  // the same change again, for those who have not asked for its value
        h->fast_until = now + HK_BLE_NEWS_MS;
    }
    for (; h->hk.changed; h->hk.changed &= h->hk.changed - 1) {
        uint32_t i = __builtin_ctzll(h->hk.changed);
        if (!(h->hk.table.characteristic[i].permissions & HK_NOTIFY) || !hk_paired(&h->hk))
            continue;
        // Each broadcast needs a number of its own, all other changes together one
        bool broadcasts = !h->connected && s->interval[i] && s->key_until && s->key_until != h->state;
        if (!broadcasts && h->counted)
            continue;
        if (!hk_ble_state_ready(h))
            return;  // again when it is saved
        state_up(h);
        if (broadcasts) {
            h->broadcasts = true;
            h->broadcast_until = now + HK_BLE_NEWS_MS;
            h->broadcast_iid = hk_characteristic_iid(&h->hk, i);
            h->broadcast_interval = s->interval[i];
            memset(h->broadcast_value, 0, sizeof h->broadcast_value);
            hk_ble_value(&h->hk, i, h->broadcast_value);  // no text has HK_NOTIFY
        } else {
            h->fast = !h->connected;
            h->fast_until = now + HK_BLE_NEWS_MS;
        }
    }
}

// ---- Advertisement ------------------------------------------------------------------------------

static void put_short(hk_out_t *o, uint32_t v) {
    hk_put(o, (uint8_t[2]){v, v >> 8}, 2);
}

static void put_byte(hk_out_t *o, uint32_t v) {
    hk_put(o, (uint8_t[1]){v}, 1);
}

static void put_name(hk_out_t *o, const char *name, uint32_t bytes, bool whole) {
    put_byte(o, bytes + 1);
    put_byte(o, whole ? 9 : 8);
    hk_put(o, name, bytes);
}

static void put_regular(const hk_ble_t *h, hk_out_t *o, hk_out_t *response) {
    uint8_t hash[HK_SETUP_HASH];
    bool has_hash = hk_setup_hash(&h->hk, hash);
    const char *name = h->hk.table.text + h->hk.table.name;
    put_byte(o, has_hash ? 0x16 : 0x12);
    put_byte(o, 0xff);
    put_short(o, APPLE);
    put_byte(o, REGULAR);
    put_byte(o, has_hash ? 0x31 : 0x2d);  // the bytes that follow, and 0x20
    put_byte(o, !hk_paired(&h->hk));
    hk_put(o, h->hk.store.device_id, 6);
    put_short(o, h->hk.table.category);
    put_short(o, h->state);
    put_byte(o, (h->hk.store.configuration - 1) % 255 + 1);
    put_byte(o, 2);  // the version of this format
    if (has_hash)
        hk_put(o, hash, sizeof hash);
    uint32_t bytes = strlen(name), room = o->size - o->n - 2, all = response->size - 2;
    put_name(o, name, bytes < room ? bytes : room, bytes <= room);
    if (bytes > room)
        put_name(response, name, bytes < all ? bytes : all, bytes <= all);
}

static void put_broadcast(const hk_ble_t *h, hk_out_t *o) {
    const hk_ble_store_t *s = &h->hk.store.ble;
    crypto_aead_ctx c;
    uint8_t tag[16], text[12] = {h->state, h->state >> 8, h->broadcast_iid, h->broadcast_iid >> 8};
    memcpy(text + 4, h->broadcast_value, sizeof h->broadcast_value);
    hk_aead_counted(&c, s->key, h->state);
    crypto_aead_write(&c, text, tag, s->advertising_id, 6, text, sizeof text);
    crypto_wipe(&c, sizeof c);
    put_byte(o, 0x1b);
    put_byte(o, 0xff);
    put_short(o, APPLE);
    put_byte(o, ENCRYPTED);
    put_byte(o, 0x36);
    hk_put(o, s->advertising_id, 6);
    hk_put(o, text, sizeof text);
    hk_put(o, tag, 4);
}

bool hk_ble_advertise(hk_ble_t *h, hk_ble_advertisement_t *a) {
    // All that can change, and a broadcast has a state number of its own. Never 0
    uint32_t air = h->state | hk_paired(&h->hk) << 16 | h->fast << 17 | h->broadcasts << 18;
    if (air == h->air)
        return false;
    h->air = air;
    memset(a, 0, sizeof *a);
    hk_out_t o = {.data = a->data, .size = sizeof a->data},
             r = {.data = a->response, .size = sizeof a->response};
    hk_put(&o, (uint8_t[3]){2, 1, 6}, 3);  // anybody can connect, and only LE
    if (h->broadcasts) {
        static const uint16_t ms[] = {[1] = 20, [2] = 1280, [3] = 2560};
        a->interval_ms = ms[h->broadcast_interval];
        put_broadcast(h, &o);
    } else {
        a->interval_ms = h->fast ? HK_BLE_FAST_MS : HK_BLE_SLOW_MS;
        put_regular(h, &o, &r);
    }
    a->bytes = o.n;
    a->response_bytes = r.n;
    return true;
}

// ---- Requests about broadcasts ------------------------------------------------------------------

bool hk_ble_configure(hk_ble_t *h, hk_in_t in, uint32_t i, hk_out_t *o) {
    enum { PROPERTIES = 1, INTERVAL = 2 };

    uint8_t flags[2], *now = &h->hk.store.ble.interval[i], to = *now;
    int n = hk_tlv_get(in, PROPERTIES, flags, 2), interval = hk_tlv_byte(in, INTERVAL);
    if (n == 2) {
        bool on = flags[0] == 1;
        if (flags[0] > 1 || flags[1] || interval == TLV_BAD || interval == 0 || interval > 3 ||
            (!on && interval > 0) ||
            (on && !(h->hk.table.characteristic[i].permissions & HK_NOTIFY)))
            return false;
        to = !on ? 0 : interval > 0 ? interval : 1;
    } else if (n != TLV_NONE || interval != TLV_NONE) {
        return false;
    }
    if (to != *now) {
        *now = to;
        h->save_target = hk_store_changed(&h->hk);
    }
    if (to)
        hk_tlv_put_byte(o, INTERVAL, to);
    hk_tlv_put(o, PROPERTIES, (uint8_t[2]){!!to, 0}, 2);
    return true;
}

bool hk_ble_configure_protocol(hk_ble_t *h, hk_in_t in, hk_out_t *o) {
    enum { MAKE_KEY = 1, GET_ALL = 2, SET_ID = 3 };

    enum { STATE = 1, CONFIGURATION = 2, ID = 3, KEY = 4 };

    hk_ble_store_t *s = &h->hk.store.ble;
    uint8_t id[6], nothing;
    int make = hk_tlv_get(in, MAKE_KEY, &nothing, 0), all = hk_tlv_get(in, GET_ALL, &nothing, 0),
        set = hk_tlv_get(in, SET_ID, id, sizeof id);
    if (make == TLV_BAD || all == TLV_BAD || set == TLV_BAD || (set >= 0 && set != sizeof id))
        return false;
    if (set > 0)
        memcpy(s->advertising_id, id, sizeof id);
    if (!make) {
        hk_derive(s->key, h->session.shared, 32,
                  h->hk.store.pairings[h->session.pairing].key, 32, "Broadcast-Encryption-Key");
        s->key_until = add_state(h->state, KEY_LASTS - 1);
    }
    if (!make || set > 0)
        h->save_target = hk_store_changed(&h->hk);
    if (all)
        return true;
    hk_tlv_put(o, STATE, (uint8_t[2]){h->state, h->state >> 8}, 2);
    hk_tlv_put_byte(o, CONFIGURATION, (h->hk.store.configuration - 1) % 255 + 1);
    hk_tlv_put(o, ID, s->advertising_id, 6);
    if (s->key_until)
        hk_tlv_put(o, KEY, s->key, 32);
    return true;
}
