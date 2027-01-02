// SPDX-License-Identifier: MIT
// Makes the board appear in Home Assistant like an ESPHome device: the device side of ESPHome's "native API". Needs
// the CMake option CYW_NET_ESPHOME. Protocol, encryption and the announcement in the network run in the Wi-Fi chip;
// this program has a table of entities and one file descriptor.
//
//   static const esphome_entity_t entities[] = {
//       {ESPHOME_LIGHT, "Lamp"},
//       {ESPHOME_SENSOR, "Temperature", .unit = "°C", .device_class = "temperature", .decimals = 1},
//   };
//   int fd = esphome_open(&(esphome_device_info_t){.name = "my-lamp", .key = key, .entities = entities, .count = 2});
//   esphome_publish(fd, 1, 21.5f);
//   while (!esphome_receive(fd, &command)) ...
//
// The file descriptor works with cyw_poll(), cyw_nonblock(), SO_RCVTIMEO, SO_SNDTIMEO and cyw_closesocket(), which
// says goodbye. cyw_send() and the others fail with EOPNOTSUPP. Connections come and go by themselves.
// cyw_poll(): POLLIN = a command waits. POLLOUT = there is room for states.
//
// It can be opened after cyw_net_start(), also before there is a network. It takes one of CYW_NET_SOCKETS, and one
// more for each client, at most CYW_NET_ESPHOME_CLIENTS. There can be one device at a time.
//
// Functions return -1 and set errno on failure.
#pragma once
#include "cyw_net.h"
#include "esphome_types.h"
#ifdef __cplusplus
extern "C" {
#endif

enum { ESPHOME_PORT = 6053 };

enum { ESPHOME_MEASUREMENT = 1, ESPHOME_TOTAL_INCREASING = 2, ESPHOME_TOTAL = 3 };  // state_class of a sensor
enum { ESPHOME_CONFIG = 1, ESPHOME_DIAGNOSTIC = 2 };                                // category

typedef struct {
    uint8_t type;      // ESPHOME_SENSOR ..., see esphome_types.h
    const char *name;  // at most ESPHOME_NAME_MAX bytes. Each only once for a type: Home Assistant knows it by that
    // All others may be left out
    const char *unit;          // of a sensor or number
    const char *device_class;  // as in Home Assistant: "temperature", "door" ... Not for lights
    const char *icon;          // "mdi:pump"
    uint8_t category;
    uint8_t state_class, decimals;  // of a sensor
    uint8_t light;                  // ESPHOME_ON_OFF, ESPHOME_DIMMABLE or ESPHOME_COLOR
    float min, max, step;           // of a number
} esphome_entity_t;

typedef struct {
    const char *name;           // in the network: a-z, 0-9 and -, at most ESPHOME_DEVICE_NAME_MAX. Becomes name.local
    const char *friendly_name;  // NULL = name
    const char *model;          // NULL = "Pico W". No dots, at most ESPHOME_MODEL_MAX
    const char *version;        // of your program. NULL = "1"
    const char *key;            // 32 bytes in base64, which Home Assistant asks for: openssl rand -base64 32
    bool plain;                 // true and no key: no encryption, and everybody in the network can read and switch
    uint16_t port;              // 0 = ESPHOME_PORT
    const esphome_entity_t *entities;
    int count;                  // at most ESPHOME_ENTITIES
} esphome_device_info_t;

// Copies everything. An entity is known by its place in the table.
// EINVAL = a name, text, key or type that is not allowed, a name twice, or no key and not `plain`.
// EMSGSIZE = a text is too long. ENOBUFS = no memory in the chip, or ESPHOME_TEXT_BYTES are used up.
// EADDRINUSE = there is a device already
int esphome_open(const esphome_device_info_t *device);

// ---- States -------------------------------------------------------------------------------------
// The chip keeps the last one of each entity and gives it to every client, also to later ones. Until the first one
// Home Assistant shows "unknown". These calls wait for room in the ring, which is short, or fail with EAGAIN.
// EINVAL = the entity does not exist or has another kind of state

int esphome_publish(int fd, int entity, float value);  // sensor or number; binary sensor, switch: 0 = off
int esphome_publish_text(int fd, int entity, const char *text);  // EMSGSIZE = over ESPHOME_TEXT_MAX
int esphome_publish_light(int fd, int entity, const esphome_state_t *state);

// ---- Commands -----------------------------------------------------------------------------------

// Waits for the next one; with cyw_nonblock() EAGAIN. Returns 0. Nothing changes by itself: do it, then publish the new
// state. Values are checked: a number is between min and max, a light only gets what it can do, from 0 to 1.
// The members of esphome_command_t that count are in its `has`
int esphome_receive(int fd, esphome_command_t *command);

// The command applied to a light: the state to show and to publish
void esphome_light_apply(esphome_state_t *light, const esphome_command_t *command);

// ---- Others -------------------------------------------------------------------------------------

int esphome_clients(int fd);  // how many want the states now
int esphome_time(int fd, uint32_t *seconds);  // since 1970, from Home Assistant. EAGAIN = not known yet

enum { ESPHOME_ERROR = 1, ESPHOME_WARNING = 2, ESPHOME_INFO = 3, ESPHOME_DEBUG = 5 };
// For clients that show the log. Lost if there is none. level: 1 to 7 as in ESPHome, else EINVAL. EMSGSIZE = over
// ESPHOME_TEXT_MAX
int esphome_log(int fd, int level, const char *text);

#ifdef __cplusplus
}
#endif
