// SPDX-License-Identifier: MIT
// Part of cyw_bt.h: who keeps the keys of bonded devices.
#pragma once
#include <stddef.h>

// The keys of bonded devices are one record of at most CYW_BT_BONDS_MAX bytes, and the program keeps it: in flash, an EEPROM,
// a file, or not at all. This library stores nothing. For the flash of the Pico with pico/store/cyw_store.h:
//
//   static int load(void *data, size_t room) { return cyw_store_get(CYW_STORE_BONDS, 1, data, room); }
//   static int save(const void *data, size_t bytes) { return cyw_store_set(CYW_STORE_BONDS, 1, data, bytes); }
//   static const cyw_bt_bonds_t bonds = {load, save};
//   cyw_bt_config_t config = {.name = "lamp", .bonds = &bonds};
enum { CYW_BT_BONDS_MAX = 1540 };
typedef struct {
    int (*load)(void *data, size_t room);  // the record that was saved last: its bytes, 0 = there is none, -1 and errno.
                                           // Called once, by cyw_bt_start()
    int (*save)(const void *data, size_t bytes);  // 0, or -1 and errno. Called by recv() and poll() when the keys have
                                                  // changed, after pairing and cyw_bt_forget_bonds()
} cyw_bt_bonds_t;
