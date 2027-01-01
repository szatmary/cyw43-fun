// SPDX-License-Identifier: MIT
// HomeKit on Bluetooth LE: the requests of HomeKit (HAP PDUs) in the values of GATT characteristics,
// with HomeKit's own pairing and encryption. Bluetooth's own pairing is not used. No Bluetooth stack,
// clock or blocking here: the owner moves the values. For one phone at a time; the others read the
// advertisement.
//
// The GATT server has a characteristic for each one of the table, hk.table.characteristic[i], and
// each service has one that tells its number, see hk_ble_uuid(). Then the owner calls:
//
// hk_ble_link()   on a connection and after its end
// hk_ble_write()  for a written value, and hk_ble_read() for a value to read
// hk_ble_poll()   in every round. It works on requests. True, once = disconnect
// hk_ble_event()  says which characteristic shall send an empty indication
// hk_ble_advertise()  what to send without a connection
//
// and hk_work(&h->hk, now) between them, see hk.h.
#pragma once
#include "hk.h"
#if !HK_BLE
#error "HK_BLE has to be 1 for all files of HomeKit"
#endif

enum {
    HK_BLE_VALUE = 512,  // longest value of a characteristic in GATT
    HK_BLE_REQUEST = 600,
    HK_BLE_REPLY = 1344,  // the list of 16 pairings
    HK_BLE_ADVERTISEMENT = 31,
    HK_BLE_LATER = -1,
    HK_BLE_REFUSED = -2,

    HK_BLE_REQUEST_MS = 10000,  // for one request with its reply, and for the first one. HomeKit's own
    HK_BLE_SILENT_MS = 30000,   // and for a secured connection without any
    HK_BLE_ENDING_MS = 200,     // so that the last reply gets out
    HK_BLE_BOOT_MS = 30000,     // advertises fast after the start
    HK_BLE_NEWS_MS = 3000,      // and after a change
    HK_BLE_FAST_MS = 20,
    HK_BLE_SLOW_MS = 318,       // between two advertisements, one of the numbers Apple recommends
};

typedef struct {
    hk_t hk;
    hk_session_t session;
    bool connected;
    bool ending, ended;  // no more requests, and the owner has been told to disconnect
    uint32_t active_at;  // the last request, or the connection
    uint64_t subscribed;
    uint64_t frames_in, frames_out;

    // The request, one at a time
    uint8_t stage;
    bool sealed;            // it began encrypted
    bool timed;             // it waits for the second part of a timed write
    bool too_long;
    uint8_t opcode, number;
    uint16_t iid;
    uint32_t at;            // its characteristic
    uint32_t started_at, timed_at;
    uint32_t bytes, done;   // of the body, or of the reply
    uint32_t next;          // for hk_pairings()
    uint32_t save_target;   // the reply waits for this one, see hk_store_tried()
    uint8_t status;
    uint8_t body[HK_BLE_REQUEST], value[HK_BLE_REQUEST];
    hk_out_t out;
    uint8_t reply[HK_BLE_REPLY];

    // Without a connection
    uint32_t air;    // what hk_ble_advertise() has last made
    uint16_t state;  // GSN: one more after changes
    uint16_t state_safe;    // the limit in the flash
    uint32_t limit_number;  // of the store that has the next limit
    bool counted;    // since the last connection or its end
    bool fast;
    uint32_t fast_until;
    bool broadcasts;
    uint32_t broadcast_until;
    uint16_t broadcast_iid;
    uint8_t broadcast_interval, broadcast_value[8];
} hk_ble_t;

// After hk_start(&h->hk, ...)
void hk_ble_start(hk_ble_t *h, uint32_t now_ms);
void hk_ble_link(hk_ble_t *h, bool connected, uint32_t now_ms);
void hk_ble_subscribed(hk_ble_t *h, uint32_t i, bool on);  // to indications, without pairing too

// i: place in the table. False = refuse it. Never takes long and needs little stack
bool hk_ble_write(hk_ble_t *h, uint32_t i, const uint8_t *data, uint32_t bytes, uint32_t now_ms);
// Returns the bytes of the value, HK_BLE_LATER: ask again after hk_ble_poll(), or HK_BLE_REFUSED
int hk_ble_read(hk_ble_t *h, uint32_t i, uint8_t *to, uint32_t size, uint32_t now_ms);
bool hk_ble_poll(hk_ble_t *h, uint32_t now_ms);
int hk_ble_event(const hk_ble_t *h);  // -1 = none
void hk_ble_event_sent(hk_ble_t *h, uint32_t i);

typedef struct {
    uint8_t data[HK_BLE_ADVERTISEMENT], response[HK_BLE_ADVERTISEMENT];
    uint8_t bytes, response_bytes;
    uint16_t interval_ms;
} hk_ble_advertisement_t;

// False = `a` is not changed, it is the same as the last time
bool hk_ble_advertise(hk_ble_t *h, hk_ble_advertisement_t *a);

// ---- What the GATT server needs -----------------------------------------------------------------

void hk_ble_uuid(uint8_t uuid[16], uint16_t type);  // in the order of the radio, as all numbers
// The characteristic with the number of a service (2 bytes, can only be read), and the descriptor
// with the number of a characteristic
extern const uint8_t hk_ble_service_number[16], hk_ble_number[16];

// ---- Only for hk_ble_*.c ------------------------------------------------------------------------

uint32_t hk_ble_value(const hk_t *hk, uint32_t i, uint8_t *to);  // a text needs HK_TEXT_MAX, others 4
bool hk_ble_before(uint32_t now_ms, uint32_t until_ms);
void hk_ble_changes(hk_ble_t *h, uint32_t now_ms);
void hk_ble_state_start(hk_ble_t *h);
bool hk_ble_state_ready(hk_ble_t *h);  // false = the next one has to wait for the flash
// The two requests that are about broadcasts. False = not valid
bool hk_ble_configure(hk_ble_t *h, hk_in_t in, uint32_t i, hk_out_t *o);
bool hk_ble_configure_protocol(hk_ble_t *h, hk_in_t in, hk_out_t *o);
