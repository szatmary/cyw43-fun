// SPDX-License-Identifier: MIT
// What a device has to remember without power, in the flash of the Pico: the Wi-Fi network, its name, the keys of HomeKit and of
// bonded Bluetooth devices. Records by kind, all in one sector, which is written to two sectors in turn with a number and a
// checksum: the newer good one counts, and a power cut at any moment of a write leaves the state before it or the one after.
//
// The places in the flash, counted from its end in sectors of 4096 bytes:
//   5 and 4     this store, CYW_STORE_AT
//   3, 2 and 1  pico-sdk: the keys of BTstack, and the last one for a workaround on the RP2350
// A program that reaches into the store's sectors gets ENOSPC from every call.
//
// Nothing here is encrypted, as these chips have no place for a key that a reader of the flash would not find: whoever holds the
// board can read the password of the network and all keys over USB. Removing a record erases its old copy too.
//
// A write stops everything for the time of an erase, typically 50 ms and at most 400 ms: interrupts are off, and the other
// core waits. A program on the second core must have called flash_safe_execute_core_init() of pico-sdk, or writing ends with
// EPERM. A sector lasts about 100000 erases, so 200000 writes; a write of what is stored already does nothing.
#pragma once
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

#ifndef CYW_STORE_AT
#define CYW_STORE_AT (PICO_FLASH_SIZE_BYTES - 5 * 4096)  // of its two sectors, from the start of the flash
#endif

enum {
    CYW_STORE_WIFI = 1,     // cyw_store_wifi_t
    CYW_STORE_NAME = 2,     // name of the device, a text with its 0
    CYW_STORE_ADDRESS = 3,  // cyw_store_address_t
    CYW_STORE_HOMEKIT = 4,  // keys and pairings, by addons/homekit
    CYW_STORE_BONDS = 5,    // keys of bonded devices, for a program that keeps those of addons/bluetooth here
    CYW_STORE_OWN = 128,    // from here to 255: the program's own kinds
};

typedef struct {  // version 1
    char name[33], password[65];
} cyw_store_wifi_t;

typedef struct {  // version 1: the arguments of cyw_net_static()
    uint32_t ip, mask, gateway, dns;
} cyw_store_address_t;

// The record of this kind, if it has this version: its bytes, 0 = there is none. A record with another version, such as one
// of a newer program, is not there for this call, and stays until somebody sets this kind. -1 and errno: EMSGSIZE = it is longer
// than `bytes`
int cyw_store_get(int kind, int version, void *data, size_t bytes);

// Replaces the record of this kind, whatever its version was. 0 bytes = removes it. Returns 0 when it is safe in the flash, or
// -1 and errno: ENOSPC = all records together are more than 4080 bytes, EPERM and EBUSY = the other core did not stop, EIO =
// the flash did not take it
int cyw_store_set(int kind, int version, const void *data, size_t bytes);

// Erases both sectors: every record of every kind
int cyw_store_erase(void);

#ifdef __cplusplus
}
#endif
