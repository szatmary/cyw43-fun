// SPDX-License-Identifier: MIT
// What the Pico and the chip share of the native API, and its limits. Define the limits for the whole project to
// change them: the chip and the Pico must agree.
#pragma once
#include <stdbool.h>
#include <stdint.h>

#ifndef CYW_NET_ESPHOME_CLIENTS
#define CYW_NET_ESPHOME_CLIENTS 3  // at the same time. Home Assistant needs one. Each takes one of CYW_NET_SOCKETS
#endif
#ifndef ESPHOME_ENTITIES
#define ESPHOME_ENTITIES 32
#endif
#ifndef ESPHOME_TEXT_BYTES
#define ESPHOME_TEXT_BYTES 2048  // names and units of all entities, and ESPHOME_TEXT_MAX + 1 for each text sensor
#endif
#ifndef ESPHOME_TEXT_MAX
#define ESPHOME_TEXT_MAX 127  // state of a text sensor and a line of the log, at most 255
#endif
enum {
    ESPHOME_DEVICE_NAME_MAX = 31,
    ESPHOME_NAME_MAX = 63,           // of an entity, and the friendly name of the device
    ESPHOME_MODEL_MAX = 31,
    ESPHOME_VERSION_MAX = 23,
    ESPHOME_ENTITY_TEXTS_MAX = 252,  // name, unit, device class and icon together, with one byte more for each
};

enum { ESPHOME_BINARY_SENSOR, ESPHOME_SENSOR, ESPHOME_SWITCH, ESPHOME_LIGHT, ESPHOME_BUTTON, ESPHOME_NUMBER,
       ESPHOME_TEXT_SENSOR, ESPHOME_TYPES };
enum { ESPHOME_ON_OFF, ESPHOME_DIMMABLE, ESPHOME_COLOR };  // what a light can do

typedef struct {
    char name[ESPHOME_DEVICE_NAME_MAX + 1], friendly_name[ESPHOME_NAME_MAX + 1], model[ESPHOME_MODEL_MAX + 1];
    char version[ESPHOME_VERSION_MAX + 1];
    uint8_t mac[6];
    uint16_t port;
    bool encrypted;
    uint8_t key[32];
    uint8_t seed[32];  // random
} esphome_setup_t;

typedef struct {
    uint8_t type, decimals, state_class, category, light;
    float min, max, step;
    char texts[ESPHOME_ENTITY_TEXTS_MAX];  // name, unit, device class, icon, each with its zero byte
} esphome_entity_setup_t;

// ---- Records in the rings of the socket that listens --------------------------------------------

// To the chip: this header, then data, filled up to 4 bytes
typedef struct {
    uint16_t entity;  // or ESPHOME_LOG
    uint16_t bytes;
    uint32_t level;   // of a line of the log
} esphome_record_t;
enum { ESPHOME_LOG = 0xffff };

typedef struct {  // of an entity that is no text. Members it does not have stay 0
    bool on;
    float value;             // number or sensor; brightness of a light, 0 to 1
    float red, green, blue;  // 0 to 1
} esphome_state_t;

// From the chip: what a client wants
enum {  // esphome_command_t.has
    ESPHOME_HAS_ON = 1,
    ESPHOME_HAS_VALUE = 2,  // of a number, or the brightness of a light
    ESPHOME_HAS_COLOR = 4,
    ESPHOME_HAS_TRANSITION = 8,
    ESPHOME_PRESSED = 16,
};
typedef struct {
    uint16_t entity;  // its place in the table
    uint16_t has;     // ESPHOME_HAS_... Only these members are set
    esphome_state_t state;
    float color_brightness;  // red, green and blue are to be multiplied with it
    uint32_t transition_ms;
} esphome_command_t;
