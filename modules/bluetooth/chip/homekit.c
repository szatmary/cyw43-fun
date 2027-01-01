// SPDX-License-Identifier: MIT
// HomeKit between the GATT server and the Pico: drives the engine in ../../net/homekit/hk_ble.c. The
// Pico has one slot, with a homekit_news_t as the message. Bonding and the Security Manager have no
// part in it, HomeKit encrypts by itself.
#include "parts.h"
#include "gatt.h"
#include "monocypher.h"
#include "../../net/homekit/hk_ble.h"
#include "../../net/homekit/homekit_chip.h"

_Static_assert(CYW_BT_CHIP_CHARACTERISTICS >= HK_CHARACTERISTICS, "see bluetooth.cmake");

static hk_ble_t h;
static bool running, more, saving;
static uint8_t in_gatt[HK_CHARACTERISTICS];  // index there

static struct {
    int i;  // the characteristic whose value is not ready yet, -1 = none
    uint8_t *to;
    uint32_t size;
} waits = {.i = -1};

// ---- GATT ---------------------------------------------------------------------------------------

static int result_of(int bytes) {
    return bytes == HK_BLE_REFUSED ? -ATT_ERROR_UNLIKELY_ERROR : bytes;
}

static int on_read(void *arg, uint8_t *to, uint32_t size) {
    int i = (int)arg, n = hk_ble_read(&h, i, to, size, cyw_time_ms());
    if (n != HK_BLE_LATER)
        return result_of(n);
    waits.i = i;
    waits.to = to;
    waits.size = size;
    return BT_GATT_LATER;
}

static int on_write(void *arg, const uint8_t *data, uint32_t bytes) {
    return hk_ble_write(&h, (int)arg, data, bytes, cyw_time_ms()) ? 0 : ATT_ERROR_UNLIKELY_ERROR;
}

static void on_subscribed(void *arg, uint32_t how) {
    hk_ble_subscribed(&h, (int)arg, how & 2);
}

static void on_link(bool connected) {
    waits.i = -1;
    hk_ble_link(&h, connected, cyw_time_ms());
}

// The same order as on the radio, backwards
static void put_uuid(uint8_t to[16], const uint8_t from[16]) {
    for (int i = 0; i < 16; i++)
        to[i] = from[15 - i];
}

static int add_service(uint32_t service, bt_characteristic_t *c) {
    uint8_t uuid[16];
    uint16_t number = hk_service_iid(&h.hk, service);
    hk_ble_uuid(uuid, h.hk.table.service[service].type);
    put_uuid(c->service, uuid);
    put_uuid(c->uuid, hk_ble_service_number);
    c->flags = CYW_GATT_READ;
    bt_gatt_begin_service();
    return bt_gatt_add_fixed(c, &number, sizeof number);
}

static int add_characteristic(uint32_t i, bt_characteristic_t *c) {
    static const bt_gatt_user_t user = {on_read, on_write, on_subscribed};
    const hk_characteristic_t *of = &h.hk.table.characteristic[i];
    uint8_t uuid[16];
    uint16_t number = hk_characteristic_iid(&h.hk, i);
    hk_ble_uuid(uuid, of->type);
    put_uuid(c->uuid, uuid);
    put_uuid(uuid, hk_ble_number);
    c->flags = CYW_GATT_READ | CYW_GATT_WRITE | (of->permissions & HK_NOTIFY ? CYW_GATT_INDICATE : 0);
    int index = bt_gatt_add_to(c, &user, (void *)i);
    in_gatt[i] = index;
    return index < 0 ? index : bt_gatt_add_descriptor(uuid, &number, sizeof number);
}

static int add_all(void) {
    bt_characteristic_t c = {.service_bytes = 16, .uuid_bytes = 16, .size = HK_BLE_VALUE};
    for (uint32_t s = 0, i = 0; s < h.hk.table.services; s++) {
        int e = add_service(s, &c);
        for (uint32_t end = i + h.hk.table.service[s].count; i < end && !e; i++)
            e = add_characteristic(i, &c);
        if (e)
            return e;
    }
    return 0;
}

// ---- Main loop ----------------------------------------------------------------------------------

static void answer(void) {
    if (waits.i < 0)
        return;
    int n = hk_ble_read(&h, waits.i, waits.to, waits.size, cyw_time_ms());
    if (n == HK_BLE_LATER)
        return;
    int i = waits.i;
    waits.i = -1;
    bt_gatt_answer(in_gatt[i], result_of(n));
}

static void send_event(void) {
    int i = hk_ble_event(&h);
    if (i >= 0 && !bt_gatt_send(in_gatt[i], NULL, 0))
        hk_ble_event_sent(&h, i);
}

static void advertise(void) {
    hk_ble_advertisement_t a;
    if (hk_ble_advertise(&h, &a))
        bt_gatt_advertise(a.data, a.bytes, a.response, a.response_bytes, a.interval_ms);
}

// One message at a time. What happens meanwhile waits in the engine, which keeps the last value of each
static void tell(void) {
    if (bt_status[BT_HOMEKIT_SLOT].rx_in != bt_rx_out(BT_HOMEKIT_SLOT))
        return;
    homekit_news_t news = {.kind = HOMEKIT_NEWS_STORE};
    if (!saving && h.hk.store_wanted != h.hk.store_saved)
        saving = true;
    else
        news = homekit_take(&h.hk);
    if (news.kind != HOMEKIT_NO_NEWS)
        bt_rx_message(BT_HOMEKIT_SLOT, &news, sizeof news);
}

void bt_homekit_step(void) {
    if (!running || bt_paused())
        return;
    more = hk_work(&h.hk);
    if (hk_ble_poll(&h, cyw_time_ms()))
        bt_gatt_disconnect();
    answer();
    send_event();
    advertise();
    tell();
}

bool bt_homekit_idle(void) {
    return !more;
}

// ---- Calls of the Pico --------------------------------------------------------------------------

// Until bt_homekit_begin() the table and the store are behind h.hk, where nothing is in use yet
typedef struct {
    hk_table_t table;
    hk_store_t store;
} start_t;

enum { BEHIND = sizeof h - offsetof(hk_ble_t, session) };

_Static_assert(sizeof(start_t) <= BEHIND && _Alignof(hk_session_t) >= _Alignof(start_t), "");

CYW_CALL(int, bt_homekit_part, uint32_t at, uint32_t bytes, const homekit_part_t *part) {
    if (running)
        return -EBUSY;
    if (at > sizeof(start_t) || bytes > sizeof(start_t) - at || bytes > sizeof part->data)
        return -EINVAL;
    memcpy((uint8_t *)&h.session + at, part->data, bytes);
    return 0;
}

// Returns the slot
CYW_CALL(int, bt_homekit_begin, const homekit_part_t *random) {
    static uint32_t ring[4];
    const start_t *start = (const start_t *)&h.session;
    bt_finish();
    if (running)
        return -EBUSY;
    if (hci_get_state() != HCI_STATE_WORKING)
        return -ENETDOWN;
    bool good = hk_start(&h.hk, &start->table, &start->store, random->data, sizeof random->data);
    crypto_wipe(&h.session, BEHIND);
    if (!good)
        return -EINVAL;
    hk_ble_start(&h, cyw_time_ms());
    bt_gatt_on_link(on_link);
    int e = add_all();
    if (e)
        return e;
    bt_take_slot(BT_HOMEKIT_SLOT, BT_CONNECTED, (bt_ring_t){(uint32_t)ring, sizeof ring}, (bt_ring_t){0});
    running = true;
    return BT_HOMEKIT_SLOT;
}

// A part of the store. Returns the number of this state of it: all parts need the same one
CYW_CALL(uint32_t, bt_homekit_store, uint32_t at, homekit_part_t *part) {
    uint32_t size = sizeof h.hk.store, bytes = at < size ? btstack_min(size - at, sizeof part->data) : 0;
    memset(part, 0, sizeof *part);
    memcpy(part->data, (const uint8_t *)&h.hk.store + at, bytes);
    return h.hk.store_wanted;
}

CYW_CALL(void, bt_homekit_saved, uint32_t number, bool failed) {
    h.hk.store_failed = failed;
    h.hk.store_saved = number;
    saving = false;
}

CYW_CALL(int, bt_homekit_set, uint32_t id, int32_t bits, bool is_float) {
    return homekit_put(&h.hk, id, bits, is_float) ? 0 : -EINVAL;
}

CYW_CALL(bool, bt_homekit_paired) {
    return hk_paired(&h.hk);
}
