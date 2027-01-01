// SPDX-License-Identifier: MIT
// A HomeKit accessory whose whole protocol runs in the Wi-Fi chip: pairing, encryption and
// connections. The Pico describes the accessory, hears what a phone has changed, and keeps the
// pairings in its flash. Two ways, never both in one program:
// - over Wi-Fi: the option CYW_NET_HOMEKIT, and cyw_net_join() before
// - over Bluetooth LE: the option CYW_BT_HOMEKIT, and cyw_bt_start() before. Once opened it stays
//   open. See ../../bluetooth/README.md
//
// For devices you make yourself. This is not certified by Apple, and the Home app says so when it
// pairs.
//
//   int home = homekit_open(&accessory, &homekit_flash);
//   for (homekit_event_t e; !homekit_read(home, &e);)
//       if (e.type == HOMEKIT_WRITTEN && e.id == LAMP)
//           switch_lamp(e.value);
//
// homekit_items.h has the description. Functions return -1 and set errno on failure. The socket
// works with cyw_poll() (POLLIN), cyw_nonblock(), SO_RCVTIMEO and cyw_closesocket().
#pragma once
#include "cyw_net.h"
#include "homekit_flash.h"
#include "homekit_items.h"
#ifdef __cplusplus
extern "C" {
#endif

#ifndef HOMEKIT_PORT
#define HOMEKIT_PORT 51826
#endif

typedef enum {
    HOMEKIT_WRITTEN,   // a controller has changed a characteristic
    HOMEKIT_IDENTIFY,  // the accessory shall show itself, for example blink
    HOMEKIT_PAIRED,    // value: 1 = has its first pairing, 0 = lost the last one
} homekit_event_type_t;

typedef struct {
    homekit_event_type_t type;
    int id;        // your number of the characteristic
    int value;     // the new value
    float number;  // the same with its fraction
} homekit_event_t;

// Starts the accessory, one at a time (EBUSY). EINVAL = the description makes no sense, ENOSPC = it is too
// large, see hk_types.h
int homekit_open(const homekit_accessory_t *accessory, const homekit_storage_t *storage);
// Waits for the next event. Of several changes of a value only the last one is told. This is also
// where changed pairings are saved, so call it again and again, or when cyw_poll() says so: the
// phone waits for it, at most 5 s. An error of the storage comes back from here; then, or when it is too
// late, the phone hears that it failed, and the pairings stay as they were
int homekit_read(int fd, homekit_event_t *event);
// The value has changed here: tells all phones that want to know. Also gives the first value after
// homekit_open(). EINVAL = no such characteristic, or the value is not allowed
int homekit_set(int fd, int id, int value);
int homekit_set_float(int fd, int id, float value);
int homekit_paired(int fd);  // 1 = it is, 0 = not
// Forgets all pairings and becomes a new device. Only before homekit_open()
int homekit_forget(const homekit_storage_t *storage);

#ifdef __cplusplus
}
#endif
