// SPDX-License-Identifier: MIT
// Memory and calls shared by the Pico (bt.c) and the chip program (chip/).
#pragma once
#include <stdbool.h>
#include <stdint.h>

#if !CYW_BT_CLASSIC
#undef CYW_BT_SOCKETS
#define CYW_BT_SOCKETS 0
#elif !defined CYW_BT_SOCKETS
#define CYW_BT_SOCKETS 3  // RFCOMM, with the listening ones
#endif
#ifndef CYW_BT_SOCKET_BYTES
#define CYW_BT_SOCKET_BYTES 1024  // ring of each RFCOMM connection in each direction, a power of two
#endif
#ifndef CYW_BT_CHARACTERISTICS
#define CYW_BT_CHARACTERISTICS 8
#endif
#ifndef CYW_BT_GATT_BYTES
#define CYW_BT_GATT_BYTES 2048  // values and queues of all characteristics
#endif
#ifndef CYW_BT_STACK
#define CYW_BT_STACK 3072  // bytes, for the work of BTstack in the chip
#endif
#ifndef CYW_BT_BONDING
#define CYW_BT_BONDING 1  // pairing and bonding of Bluetooth itself
#endif
#ifndef CYW_BT_HOMEKIT
#define CYW_BT_HOMEKIT 0  // HomeKit accessory, see ../homekit/cyw_homekit.h
#endif
#if CYW_BT_HOMEKIT
#include "../homekit/homekit_record.h"
#endif
#define CYW_BT_EVENTS    16    // that wait
#define CYW_BT_KEY_BYTES 1536  // keys of bonded devices

// Slots: what has a file descriptor. 0 = events, then the sockets, the characteristics, and HomeKit
#define BT_SLOTS        (1 + CYW_BT_SOCKETS + CYW_BT_CHARACTERISTICS + CYW_BT_HOMEKIT)
#define BT_GATT_SLOT    (1 + CYW_BT_SOCKETS)
#define BT_HOMEKIT_SLOT (BT_GATT_SLOT + CYW_BT_CHARACTERISTICS)

enum {  // bt_status_t.state
    BT_FREE,
    BT_OPEN,       // a socket before listen()
    BT_LISTENS,
    BT_OPENING,    // the other side connects
    BT_CONNECTED,  // also events and characteristics in use
    BT_ENDED,
    BT_CLOSING,    // the Pico has closed it, the rest of the data is on its way
};

typedef struct {
    uint32_t at, size;  // address in the chip; a power of two, 0 = none
} bt_ring_t;

// Byte counts run freely; the place in the ring is count % size. Each word has one writer.
// Events and characteristics have messages in their rings: the length in 4 bytes, then the data, filled
// up to 4 bytes. Sockets have bytes.
// Written by the chip. The Pico reads it from the first word to the last: if `state` is BT_ENDED, the
// rx_in read after it is final.
typedef struct {
    uint32_t state;
    uint32_t rx_in, tx_out;
    bt_ring_t rx, tx;
    uint32_t longest;     // message that send() takes
    uint32_t parent;      // slot of the listening socket, while it waits for accept()
    uint32_t lost;        // messages without room
    uint8_t channel;      // RFCOMM
    uint8_t address[6];   // of the other side
    uint8_t unused;
} bt_status_t;

// Written by the Pico
typedef struct {
    uint32_t rx_out, tx_in;
} bt_control_t;

enum { BT_NAME_MAX = 29 };  // what an advertisement has room for

typedef struct {
    char name[32];
    uint32_t class_of_device;
    uint8_t address[6];
    uint8_t io, need_passkey, classic, unused[3];
} bt_setup_t;

typedef struct {
    uint8_t service[16], uuid[16];  // first byte of the text first. A short one has 2 bytes and zeros
    uint8_t service_bytes, uuid_bytes;
    uint16_t flags, size, queue;
} bt_characteristic_t;

// Records: tag, length, data, filled up to 4 bytes. `changes` is odd while the chip writes
typedef struct {
    uint32_t changes, used;
    uint8_t data[CYW_BT_KEY_BYTES];
} bt_keys_t;

typedef struct {
    uint32_t hci_in, hci_out, hci_error;  // hci_error: the firmware took no packets for 100 ms
    uint32_t no_key_room;  // keys that were not stored
    uint32_t longest_us, start_us;  // longest bt_loop() since bt_working, and before (with a key pair)
    uint32_t stack_left;            // never used, of CYW_BT_STACK
} bt_health_t;

enum { BT_CONFIRM, BT_REJECT, BT_PASSKEY, BT_PAIR, BT_DISCONNECT };  // answers
