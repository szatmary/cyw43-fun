// SPDX-License-Identifier: MIT
// From the description of an accessory to the table for the chip, see homekit_items.h.
#include <errno.h>
#include <string.h>
#include "homekit_items.h"

enum { INFORMATION = 0x3E, PAIRING = 0x55, PROTOCOL = 0xA2 };  // services of HomeKit itself

enum {
    IDENTIFY = 0x14,
    MANUFACTURER = 0x20,
    MODEL = 0x21,
    NAME = 0x23,
    SERIAL = 0x30,
    FIRMWARE = 0x52,
    VERSION = 0x37,
    SIGNATURE = 0xA5,  // these only on Bluetooth
    PAIR_SETUP = 0x4C,
    PAIR_VERIFY = 0x4E,
    PAIRING_FEATURES = 0x4F,
    PAIRINGS = 0x50,
};

typedef struct {
    hk_table_t *t;
    uint32_t text_bytes;
    int error;
} builder_t;

static void fail(builder_t *b, int error) {
    if (!b->error)
        b->error = error;
}

static uint32_t add_text(builder_t *b, const char *text) {
    size_t n = strlen(text) + 1;
    if (n < 2 || n > HK_TEXT_MAX + 1) {
        fail(b, EINVAL);
        return 0;
    }
    for (uint32_t at = 0; at < b->text_bytes;
         at += strlen(b->t->text + at) + 1)  // names often come twice
        if (!strcmp(b->t->text + at, text))
            return at;
    if (n > HK_TEXT_BYTES - b->text_bytes) {
        fail(b, ENOSPC);
        return 0;
    }
    uint32_t at = b->text_bytes;
    memcpy(b->t->text + at, text, n);
    b->text_bytes += n;
    return at;
}

static void add_service(builder_t *b, uint16_t type) {
    if (b->t->services == HK_SERVICES)
        fail(b, ENOSPC);
    else
        b->t->service[b->t->services++].type = type;
}

static void add(builder_t *b, uint16_t type, const hk_characteristic_t *c) {
    hk_table_t *t = b->t;
    if (!t->services) {
        fail(b, EINVAL);
        return;
    }
    if (t->characteristics == HK_CHARACTERISTICS) {
        fail(b, ENOSPC);
        return;
    }
    hk_characteristic_t *to = &t->characteristic[t->characteristics++];
    *to = *c;
    to->type = type;
    t->service[t->services - 1].count++;
}

static void add_string(builder_t *b, uint16_t type, const char *text) {
    hk_characteristic_t c = {.id = HK_OWN, .format = HK_STRING, .permissions = HK_READ};
    c.value.text = add_text(b, text);
    add(b, type, &c);
}

#if HK_BLE
static void add_own(builder_t *b, uint16_t type, uint8_t format, uint8_t permissions) {
    hk_characteristic_t c = {.id = HK_OWN, .format = format, .permissions = permissions};
    add(b, type, &c);
}

static void add_transport(builder_t *b) {
    add_service(b, PROTOCOL);
    add_own(b, SIGNATURE, HK_DATA, HK_READ);
    add_string(b, VERSION, "2.2.0");
    add_service(b, PAIRING);
    add_own(b, PAIR_SETUP, HK_TLV8, HK_READ | HK_WRITE | HK_OPEN);
    add_own(b, PAIR_VERIFY, HK_TLV8, HK_READ | HK_WRITE | HK_OPEN);
    add_own(b, PAIRING_FEATURES, HK_UINT8, HK_READ | HK_OPEN);  // 0: no proof of a certification
    add_own(b, PAIRINGS, HK_TLV8, HK_READ | HK_WRITE);
}
#else
static void add_transport(builder_t *b) {
    add_service(b, PROTOCOL);
    add_string(b, VERSION, "1.1.0");
}
#endif

static bool code_valid(const char *code) {
    static const char *const refused[] = {"123-45-678",
                                          "876-54-321"};  // HomeKit does not take these
    bool same = true;
    if (!code || strlen(code) != 10)
        return false;
    for (int i = 0; i < 10; i++) {
        bool dash = i == 3 || i == 6;
        if (dash ? code[i] != '-' : code[i] < '0' || code[i] > '9')
            return false;
        same &= dash || code[i] == code[0];
    }
    return !same && strcmp(code, refused[0]) && strcmp(code, refused[1]);
}

static bool setup_id_valid(const char *id) {
    for (int i = 0; i < 4; i++)
        if (!((id[i] >= '0' && id[i] <= '9') || (id[i] >= 'A' && id[i] <= 'Z')))
            return false;
    return !id[4];
}

static const char *or(const char *text, const char *other) {
    return text ? text : other;
}

int homekit_table(const homekit_accessory_t *a, hk_table_t *t) {
    builder_t b = {.t = t};
    const hk_characteristic_t identify = {.id = HK_OWN, .format = HK_BOOL, .permissions = HK_WRITE};
    memset(t, 0, sizeof *t);
    if (!a->name || !a->category || !a->count || !a->items[0].service || !code_valid(a->code) ||
        (a->setup_id && !setup_id_valid(a->setup_id)))
        return EINVAL;
    t->category = a->category;
    strcpy(t->code, a->code);
    strcpy(t->setup_id, or(a->setup_id, ""));
    t->name = add_text(&b, a->name);
    t->model = add_text(&b, or(a->model, "Pico W"));
    add_service(&b, INFORMATION);
    add(&b, IDENTIFY, &identify);
    add_string(&b, MANUFACTURER, or(a->manufacturer, "DIY"));
    add_string(&b, MODEL, or(a->model, "Pico W"));
    add_string(&b, NAME, a->name);
    add_string(&b, SERIAL, or(a->serial, "0000"));
    add_string(&b, FIRMWARE, or(a->firmware, "1.0.0"));
    add_transport(&b);
    for (size_t i = 0; i < a->count && !b.error; i++) {
        const homekit_item_t *item = &a->items[i];
        if (!item->service) {
            if (item->characteristic.id == HK_OWN || item->characteristic.format == HK_STRING)
                fail(&b, EINVAL);
            add(&b, item->type, &item->characteristic);
            continue;
        }
        if (!t->service[t->services - 1].count)
            fail(&b, EINVAL);
        add_service(&b, item->type);
        t->service[t->services - 1].primary = !i;
#if HK_BLE
        if (!i)
            add_own(&b, SIGNATURE, HK_DATA, HK_READ);  // tells that it is the primary one
#endif
        if (item->name)
            add_string(&b, NAME, item->name);
    }
    if (!t->service[t->services - 1].count)
        fail(&b, EINVAL);
    return b.error;
}
