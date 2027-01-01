// SPDX-License-Identifier: MIT
// The table of the accessory and its values, for hk.h.
#include "hk.h"
#include <string.h>
#include "monocypher-ed25519.h"

_Static_assert(HK_CHARACTERISTICS <= 64, "sets of them have 64 bits");

static bool allowed(const hk_characteristic_t *c, hk_value_t v) {
    switch (c->format) {
    case HK_FLOAT:  // written so that NaN is refused
        return v.f >= (c->limited ? c->min.f : -3.4e38f) &&
               v.f <= (c->limited ? c->max.f : 3.4e38f);
    case HK_STRING:
    case HK_TLV8:
    case HK_DATA:
        return false;  // texts are fixed, and the others belong to the transport
    case HK_UINT32:
        return !c->limited ||
               ((uint32_t)v.i >= (uint32_t)c->min.i && (uint32_t)v.i <= (uint32_t)c->max.i);
    }
    int32_t low = c->format == HK_INT ? INT32_MIN : 0;
    int32_t high = c->format == HK_BOOL     ? 1
                   : c->format == HK_UINT8  ? UINT8_MAX
                   : c->format == HK_UINT16 ? UINT16_MAX
                                            : INT32_MAX;
    if (c->limited) {
        low = c->min.i;
        high = c->max.i;
    }
    if (v.i < low || v.i > high)
        return false;
    return !c->limited || c->step.i <= 0 ||
           !(((uint32_t)v.i - (uint32_t)low) % (uint32_t)c->step.i);
}

// The table comes from the other processor: nothing in it may lead outside of it
static bool text_sound(const hk_table_t *t, uint32_t at) {
    return at < HK_TEXT_BYTES && strlen(t->text + at) <= HK_TEXT_MAX;
}

static bool sound(const hk_table_t *t) {
    uint32_t sum = 0;
    bool good = t->services && t->services <= HK_SERVICES &&
                t->characteristics <= HK_CHARACTERISTICS && !t->text[HK_TEXT_BYTES - 1] &&
                !t->code[sizeof t->code - 1] && !t->setup_id[4];
    for (int i = 0; good && i < t->services; i++) {
        sum += t->service[i].count;
        good = t->service[i].count;
    }
    good = good && sum == t->characteristics && text_sound(t, t->name) && text_sound(t, t->model);
    for (int i = 0; good && i < t->characteristics; i++) {
        const hk_characteristic_t *c = &t->characteristic[i];
        good = c->format <= (HK_BLE ? HK_DATA : HK_STRING) && c->unit <= HK_SECONDS;
        if (good && c->format == HK_STRING)
            good = text_sound(t, c->value.text);
        if (good && c->format == HK_BOOL)
            good = c->value.i == 0 || c->value.i == 1;
    }
    return good;
}

// Whatever a controller may keep of the accessory goes into the hash, so not the values
static void hash_table(const hk_table_t *table, uint8_t hash[8]) {
    uint8_t digest[64];
    crypto_sha512_ctx h;
    crypto_sha512_init(&h);
    crypto_sha512_update(&h, (const uint8_t *)table->service,
                         table->services * sizeof table->service[0]);
    for (int i = 0; i < table->characteristics; i++) {
        hk_characteristic_t c = table->characteristic[i];
        if (c.format != HK_STRING)
            c.value.i = 0;
        crypto_sha512_update(&h, (const uint8_t *)&c, sizeof c);
    }
    crypto_sha512_update(&h, (const uint8_t *)table->text, sizeof table->text);
    crypto_sha512_final(&h, digest);
    memcpy(hash, digest, 8);
}

bool hk_start(hk_t *hk, const hk_table_t *table, const hk_store_t *store, const void *random,
              uint32_t bytes) {
    if (!sound(table))
        return false;
    memset(hk, 0, sizeof *hk);
    hk->table = *table;
    hk->store = *store;
    crypto_random_add(&hk->random, random, bytes);
    hk_store_t *s = &hk->store;
    uint8_t hash[8], seed[32];
    hash_table(table, hash);
    if (s->format != HK_STORE_FORMAT) {
        memset(s, 0, sizeof *s);
        s->format = HK_STORE_FORMAT;
        crypto_random(&hk->random, s->seed, sizeof s->seed);
        crypto_random(&hk->random, s->device_id, sizeof s->device_id);
#if HK_BLE
        memcpy(s->ble.advertising_id, s->device_id, sizeof s->device_id);
#endif
        hk_store_changed(hk);
    }
    for (int i = 0; i < HK_PAIRINGS; i++)
        if (s->pairings[i].id_bytes > sizeof s->pairings[i].id)
            return false;
    if (memcmp(hash, s->table, sizeof hash)) {
        memcpy(s->table, hash, sizeof hash);
#if HK_BLE
        memset(s->ble.interval, 0, sizeof s->ble.interval);  // the places are others now
#endif
        s->configuration = s->configuration >= 65535 ? 1 : s->configuration + 1;
        hk_store_changed(hk);
    }
    crypto_random_add(&hk->random, s->seed,
                      sizeof s->seed);  // helps if `random` was worse than it should be
    memcpy(seed, s->seed, sizeof seed);
    crypto_ed25519_key_pair(hk->secret, hk->public, seed);  // clears the seed
    return true;
}

// ---- Values -------------------------------------------------------------------------------------

uint32_t hk_service_of(const hk_t *hk, uint32_t i) {
    uint32_t service = 0, end = hk->table.service[0].count;
    while (i >= end)
        end += hk->table.service[++service].count;
    return service;
}

uint32_t hk_service_iid(const hk_t *hk, uint32_t service) {
    uint32_t n = service + 1;
    for (uint32_t i = 0; i < service; i++)
        n += hk->table.service[i].count;
    return n;
}

uint32_t hk_characteristic_iid(const hk_t *hk, uint32_t i) {
    return i + hk_service_of(hk, i) + 2;
}

int hk_find(const hk_t *hk, uint32_t iid) {
    for (int i = 0; i < hk->table.characteristics; i++)
        if (hk_characteristic_iid(hk, i) == iid)
            return i;
    return -1;
}

int hk_subscribe(hk_t *hk, hk_session_t *s, uint32_t i, bool on) {
    uint64_t bit = 1ull << i;
    if (!(hk->table.characteristic[i].permissions & HK_NOTIFY))
        return HK_E_NO_EVENTS;
    s->events = on ? s->events | bit : s->events & ~bit;
    s->news &= s->events;
    return HK_OK;
}

static void change(hk_t *hk, const hk_session_t *by, uint32_t i, hk_value_t v) {
    hk_characteristic_t *c = &hk->table.characteristic[i];
    bool news = c->value.i != v.i || c->permissions & HK_EVENT_ONLY;
    c->value = v;
#if HK_BLE
    hk->changed |= (uint64_t)news << i;
#endif
    for (int k = 0; news && k < HK_SESSIONS; k++)
        if (hk->sessions[k] && hk->sessions[k] != by)
            hk->sessions[k]->news |= hk->sessions[k]->events & 1ull << i;
}

int hk_write(hk_t *hk, hk_session_t *s, uint32_t i, hk_value_t v, bool timed) {
    const hk_characteristic_t *c = &hk->table.characteristic[i];
    if (!(c->permissions & HK_WRITE))
        return HK_E_READ_ONLY;
    if (!allowed(c, v) || (c->permissions & HK_TIMED && !timed))
        return HK_E_VALUE;
    if (c->id == HK_OWN) {  // the only one of ours that can be written is Identify
        if (v.i)
            hk->news |= HK_NEWS_IDENTIFY;
        return HK_OK;
    }
    change(hk, s, i, v);
    hk->written |= 1ull << i;
    return HK_OK;
}

static int find_own(const hk_t *hk, uint32_t id) {  // by the number of the application
    for (int i = 0; id != HK_OWN && i < hk->table.characteristics; i++)
        if (hk->table.characteristic[i].id == id)
            return i;
    return -1;
}

bool hk_is_float(const hk_t *hk, uint32_t id) {
    int i = find_own(hk, id);
    return i >= 0 && hk->table.characteristic[i].format == HK_FLOAT;
}

bool hk_set(hk_t *hk, uint32_t id, hk_value_t v) {
    int i = find_own(hk, id);
    if (i < 0 || !allowed(&hk->table.characteristic[i], v))
        return false;
    change(hk, NULL, i, v);
    return true;
}

bool hk_take_written(hk_t *hk, uint32_t *id, hk_value_t *v) {
    if (!hk->written)
        return false;
    int i = __builtin_ctzll(hk->written);
    hk->written &= hk->written - 1;
    *id = hk->table.characteristic[i].id;
    *v = hk->table.characteristic[i].value;
    return true;
}

// ---- Discovery ----------------------------------------------------------------------------------

void hk_device_id(const hk_t *hk, char text[HK_DEVICE_ID_TEXT]) {
    for (int i = 0; i < 6; i++) {
        uint8_t b = hk->store.device_id[i];
        *text++ = "0123456789ABCDEF"[b >> 4];
        *text++ = "0123456789ABCDEF"[b & 15];
        *text++ = i < 5 ? ':' : 0;
    }
}

bool hk_setup_hash(const hk_t *hk, uint8_t hash[HK_SETUP_HASH]) {
    char text[4 + HK_DEVICE_ID_TEXT];
    uint8_t digest[64];
    if (!hk->table.setup_id[0])
        return false;
    memcpy(text, hk->table.setup_id, 4);
    hk_device_id(hk, text + 4);
    crypto_sha512(digest, (const uint8_t *)text, 4 + HK_DEVICE_ID_TEXT - 1);
    memcpy(hash, digest, HK_SETUP_HASH);
    return true;
}
