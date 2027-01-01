// SPDX-License-Identifier: MIT
// GATT server for code in the chip. gatt_pico.c puts the file descriptors of the Pico on it. Everything
// here runs in the main loop; the table is filled after bt_gatt_begin() and before the first connection.
#pragma once
#include "../cyw_bt_types.h"

#ifndef CYW_BT_CHIP_CHARACTERISTICS
#define CYW_BT_CHIP_CHARACTERISTICS 0  // of code in the chip, besides the ones of the Pico
#endif

enum { BT_GATT_LONGEST = 512, BT_GATT_LATER = -1000 };

// What a characteristic does. `arg` is from bt_gatt_add_to(). NULL = not used
typedef struct {
    // Puts the value into `to` and returns its bytes, or -error of ATT. It is called once for a value, also
    // if the other side reads it in parts. BT_GATT_LATER: `to` stays valid, bt_gatt_answer() follows.
    int (*read)(void *arg, uint8_t *to, uint32_t size);
    // A whole value, also if it came in parts. Returns 0 or an error of ATT
    int (*write)(void *arg, const uint8_t *data, uint32_t bytes);
    void (*subscribed)(void *arg, uint32_t how);  // 1 = notifications, 2 = indications, 0 = none
    void (*confirmed)(void *arg);                 // the other side has the indication
} bt_gatt_user_t;

// c: `queue` is not used. A service begins where c->service changes, or after bt_gatt_begin_service(): for two
// with the same UUID. Returns its index, or -ENOMEM: not enough
// of CYW_BT_CHIP_CHARACTERISTICS or CYW_BT_DB_BYTES. The handles depend only on the order of these calls.
void bt_gatt_begin_service(void);
int bt_gatt_add_to(const bt_characteristic_t *c, const bt_gatt_user_t *user, void *arg);
// A characteristic that never changes, and a descriptor like that for the last characteristic. 0 or -ENOMEM
int bt_gatt_add_fixed(const bt_characteristic_t *c, const void *data, uint32_t bytes);
int bt_gatt_add_descriptor(const uint8_t uuid[16], const void *data, uint32_t bytes);

void bt_gatt_answer(int index, int result);  // as read() would have returned it
// Notification or indication, as the other side wants it. 0, -ENOTCONN: nobody has subscribed, or -EAGAIN:
// not now, in particular while an indication is not confirmed. What is longer than the MTU - 3 is cut.
int bt_gatt_send(int index, const void *data, uint32_t bytes);
uint32_t bt_gatt_mtu(void);  // 0 = not connected
void bt_gatt_on_link(void (*f)(bool connected));  // after subscribed(0) of all characteristics
void bt_gatt_disconnect(void);

// Own advertisement in place of the one of bt_advertise(): up to 31 bytes each, and the time between two in
// ms (20 to 10240). It can be changed at any time. It pauses during a connection and goes on by itself.
void bt_gatt_advertise(const void *data, uint32_t bytes, const void *response, uint32_t response_bytes, uint32_t ms);
