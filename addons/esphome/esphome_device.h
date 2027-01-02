// SPDX-License-Identifier: MIT
// The device as the clients of the native API see it: who it is, its entities and their states, and the messages
// about them. No sockets, clock or encryption. Numbers and fields of the messages: api.proto of ESPHome.
#pragma once
#include "crypto_slices.h"
#include "esphome_types.h"
#include "protobuf.h"

enum {  // messages
    API_HELLO = 1,
    API_HELLO_REPLY = 2,
    API_LOGIN = 3,  // until 2025
    API_LOGIN_REPLY = 4,
    API_DISCONNECT = 5,
    API_DISCONNECT_REPLY = 6,
    API_PING = 7,
    API_PING_REPLY = 8,
    API_INFO = 9,
    API_INFO_REPLY = 10,
    API_LIST = 11,
    API_LIST_END = 19,
    API_STATES = 20,
    API_LOGS = 28,
    API_LOGS_REPLY = 29,
    API_LIGHT = 32,
    API_SWITCH = 33,
    API_TIME = 36,
    API_TIME_REPLY = 37,
    API_NUMBER = 51,
    API_BUTTON = 62,
};

typedef struct {
    uint32_t key;    // the clients call it so
    uint8_t type, decimals, state_class, category, light;
    bool known;      // it has a state
    bool on;
    uint16_t texts;  // place of its four texts
    uint16_t state_text;
    uint32_t min, max, step;              // floats as bits: the chip never calculates with them
    uint32_t value, red, green, blue;
} esphome_entity_rec_t;

typedef struct {
    esphome_setup_t is;
    uint32_t count, text_used;
    esphome_entity_rec_t entities[ESPHOME_ENTITIES];
    char text[ESPHOME_TEXT_BYTES];

    // Commands for the Pico
    uint8_t *ring;
    uint32_t ring_size;  // a power of two
    uint32_t ring_in, ring_out;

    uint32_t time, time_at;  // seconds since 1970 when the clock of the chip was time_at. 0 = not known
    uint32_t time_set_at;    // when a client has told it

    // X25519, one calculation at a time: our keys for the next connection in advance, and the exchange of keys
    uint8_t secret[32], public[32];
    bool spare;          // both are there
    crypto_slices_t slices;
    const void *worker;  // who calculates: the device or a connection. NULL = nobody
    bool worked;         // the result is there
} esphome_device_t;

bool esphome_device_open(esphome_device_t *d, const esphome_setup_t *setup, uint8_t *ring, uint32_t ring_size,
                         uint32_t ring_at);
// Returns its number, or -1: no room, or -2: a text is not allowed, or an entity of this type has the same name
int esphome_device_add(esphome_device_t *d, const esphome_entity_setup_t *e);
// A new state. Returns false if it makes no sense for this entity
bool esphome_device_state(esphome_device_t *d, uint32_t entity, const void *data, uint32_t bytes);

// Write a message and return its number, 0 = nothing to say
uint32_t esphome_write_info(const esphome_device_t *d, pb_out_t *o);
uint32_t esphome_write_entity(const esphome_device_t *d, uint32_t entity, pb_out_t *o);
uint32_t esphome_write_state(const esphome_device_t *d, uint32_t entity, pb_out_t *o);

static inline bool esphome_command_room(const esphome_device_t *d) {
    return d->ring_size - (d->ring_in - d->ring_out) >= sizeof(esphome_command_t);
}
// A message of a client. Commands go into the ring, which has room. Other messages are ignored
void esphome_read_command(esphome_device_t *d, uint32_t message, pb_in_t *in);

uint32_t esphome_device_time(esphome_device_t *d, uint32_t now_ms);  // call it now and then. 0 = not known

void esphome_mac_text(const esphome_device_t *d, char to[18], const char *digits, const char *between);
