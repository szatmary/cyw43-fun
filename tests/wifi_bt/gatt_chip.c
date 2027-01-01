// SPDX-License-Identifier: MIT
// Characteristics of code in the chip, for the case "in the chip" of tests/bt_pairing.py
#include "parts.h"
#include "gatt.h"

CYW_SHARED(uint32_t, test_reads);
CYW_SHARED(uint32_t, test_subscribed);
CYW_SHARED(uint32_t, test_confirmed);
CYW_SHARED(uint32_t, test_written);
CYW_SHARED(uint32_t, test_writes);
CYW_SHARED(uint32_t, test_links);  // connected + 100 * disconnected
uint8_t test_value[BT_GATT_LONGEST];

enum { SLOW, LONG, COUNTER };
static uint8_t *answer;

static int slow_read(void *arg, uint8_t *to, uint32_t size) {
    test_reads++;
    answer = to;
    return BT_GATT_LATER;
}

static int long_write(void *arg, const uint8_t *data, uint32_t bytes) {
    if (bytes && data[0] == 0xff)
        return 0x81;  // an error of the application
    memcpy(test_value, data, bytes);
    test_written = bytes;
    test_writes++;
    return 0;
}

static void counter_subscribed(void *arg, uint32_t how) {
    test_subscribed = how;
}

static void counter_confirmed(void *arg) {
    test_confirmed++;
}

static void link_changed(bool connected) {
    test_links += connected ? 1 : 100;
}

CYW_CALL(int, test_table) {
    static const bt_gatt_user_t users[] = {
        [SLOW] = {.read = slow_read},
        [LONG] = {.write = long_write},
        [COUNTER] = {.subscribed = counter_subscribed, .confirmed = counter_confirmed},
    };
    static const uint16_t flags[] = {CYW_GATT_READ, CYW_GATT_WRITE, CYW_GATT_INDICATE};
    static const uint8_t note[16] = {0xdc, 0x46, 0xf0, 0xfe};
    bt_characteristic_t c = {.service = {0x12, 0x34}, .service_bytes = 2, .uuid_bytes = 2, .size = BT_GATT_LONGEST};
    for (int i = 0; i < 3; i++) {
        c.uuid[0] = 0xa0;
        c.uuid[1] = i;
        c.flags = flags[i];
        int e = bt_gatt_add_to(&c, &users[i], NULL);
        if (e != i || bt_gatt_add_descriptor(note, &(uint16_t){0x1200 + i}, 2))
            return -1;
    }
    c.uuid[1] = 3;
    c.flags = CYW_GATT_READ;
    bt_gatt_on_link(link_changed);
    return bt_gatt_add_fixed(&c, "fixed", 5);
}

CYW_CALL(void, test_answer, int bytes) {  // below 0: an error
    for (int i = 0; i < bytes; i++)
        answer[i] = i;
    bt_gatt_answer(SLOW, bytes);
}

CYW_CALL(int, test_send, uint32_t value, uint32_t bytes) {
    return bt_gatt_send(COUNTER, &value, bytes);
}

CYW_CALL(void, test_disconnect) {
    bt_gatt_disconnect();
}

CYW_CALL(void, test_advertise, uint32_t ms) {
    bt_gatt_advertise("\x04\xffone", 5, "\x04\xfftwo", 5, ms);
}
