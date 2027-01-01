// SPDX-License-Identifier: MIT
// What the Pico and the chip share: the table of the accessory and what is kept in the flash of the
// Pico.
#pragma once
#include <stdbool.h>
#include <stdint.h>

#ifndef HK_BLE
#define HK_BLE 0  // HomeKit on Bluetooth LE, hk_ble.h, in place of TCP/IP. Both never together
#endif
#ifndef HK_SERVICES
#define HK_SERVICES (8 + HK_BLE)  // two of them are HomeKit's own, three on Bluetooth
#endif
#ifndef HK_CHARACTERISTICS  // at most 64. HomeKit's own take 7, the name of a service one
#define HK_CHARACTERISTICS (32 + 6 * HK_BLE)
#endif
#ifndef HK_TEXT_BYTES
#define HK_TEXT_BYTES 384  // all texts, each with a zero byte
#endif
#define HK_TEXT_MAX 64  // the longest one
#define HK_PAIRINGS 16  // HomeKit asks for 16

// ---- The accessory ------------------------------------------------------------------------------

enum {  // hk_characteristic_t.format
    HK_BOOL,
    HK_UINT8,
    HK_UINT16,
    HK_UINT32,
    HK_INT,
    HK_FLOAT,
    HK_STRING,
    HK_TLV8,  // these two only on Bluetooth
    HK_DATA,
};

enum {  // .permissions
    HK_READ = 1,
    HK_WRITE = 2,
    HK_NOTIFY = 4,
    HK_TIMED = 8,  // only accepts timed writes, for locks and garage doors
    HK_HIDDEN = 16,
    HK_EVENT_ONLY = 32,  // a button: reading gives null, and each hk_set() is an event
    HK_OPEN = 64,        // for pairing on Bluetooth: works without encryption
};

enum { HK_NO_UNIT, HK_CELSIUS, HK_PERCENT, HK_ARC_DEGREES, HK_LUX, HK_SECONDS };  // .unit

typedef union {
    int32_t i;  // also bool and unsigned
    float f;
    uint32_t text;  // place in the texts
} hk_value_t;

typedef struct {
    uint16_t type;  // Apple's number of it
    uint16_t id;    // the application's number of it, HK_OWN = not for the application
    uint8_t format, permissions, unit;
    bool limited;                      // min, max and step count
    hk_value_t value, min, max, step;  // step 0 = any
} hk_characteristic_t;

enum { HK_OWN = 0xffff };

typedef struct {
    uint16_t type;
    uint8_t count;  // of its characteristics, which follow those of the service before
    bool primary;
} hk_service_t;

// Numbers of HomeKit: services and their characteristics count together from 1, in this order
typedef struct {
    uint16_t category;
    uint16_t name, model;  // places in the texts
    uint8_t services, characteristics;
    char code[11];     // "123-45-678"
    char setup_id[5];  // 4 letters or digits, "" = none
    hk_service_t service[HK_SERVICES];
    hk_characteristic_t characteristic[HK_CHARACTERISTICS];
    char text[HK_TEXT_BYTES];
} hk_table_t;

// ---- Kept in the flash --------------------------------------------------------------------------

typedef struct {
    uint8_t id[36], id_bytes;  // 0 = free
    bool admin;
    uint8_t key[32];
} hk_pairing_t;

// The same with both transports, so that an accessory keeps its pairings when it changes to the other
enum { HK_STORE_FORMAT = 2 };

typedef struct {  // only for Bluetooth
    uint16_t state_limit;     // GSN never gets higher before it is saved again. 0 = new
    uint16_t key_until;       // the GSN at which the key for broadcasts is too old. 0 = no key
    uint8_t key[32];          // a secret
    uint8_t advertising_id[6];
    uint8_t interval[64];  // of the broadcasts of each characteristic, 0 = it has none
} hk_ble_store_t;

typedef struct {
    uint32_t format;   // anything else than HK_STORE_FORMAT = nothing stored yet
    uint8_t seed[32];  // of the accessory's long-term key: a secret
    uint8_t device_id[6];
    uint8_t failures;  // wrong codes since the last pairing
    uint8_t unused;
    uint32_t configuration;  // c#: one more whenever the table has changed
    uint8_t table[8];        // start of its hash
    hk_pairing_t pairings[HK_PAIRINGS];
    hk_ble_store_t ble;
} hk_store_t;
