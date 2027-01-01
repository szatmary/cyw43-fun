// SPDX-License-Identifier: MIT
// The description of an accessory for cyw_homekit.h: services with their characteristics, in one list.
//
//   enum { LAMP, LEVEL };  // our own numbers, for homekit_read() and homekit_set()
//   static const homekit_item_t items[] = {
//       HOMEKIT_LIGHTBULB("Lamp"),
//       HOMEKIT_ON(LAMP),
//       HOMEKIT_BRIGHTNESS(LEVEL),
//   };
//
// A service needs certain characteristics, or HomeKit refuses the accessory: they stand behind it here.
#pragma once
#include <stddef.h>
#include "hk_types.h"

typedef struct {
    bool service;
    uint16_t type;     // Apple's number
    const char *name;  // of a service, as the phone shows it. NULL = none
    hk_characteristic_t characteristic;  // if it is not a service. Its type stays empty
} homekit_item_t;

// For what is missing below
#define HOMEKIT_SERVICE(number, text) {.service = true, .type = number, .name = text}
#define HOMEKIT_CHARACTERISTIC(number, own, kind, what, ...)                                       \
    {.type = number, .characteristic = {.id = own, .format = kind, .permissions = what, __VA_ARGS__}}
#define HOMEKIT_RANGE(member, low, high, steps)                                                    \
    .limited = true, .min.member = low, .max.member = high, .step.member = steps

#define HOMEKIT_SHOWN   (HK_READ | HK_NOTIFY)
#define HOMEKIT_CHANGED (HK_READ | HK_WRITE | HK_NOTIFY)

// ---- Services -----------------------------------------------------------------------------------

#define HOMEKIT_LIGHTBULB(name)          HOMEKIT_SERVICE(0x43, name)  // ON
#define HOMEKIT_SWITCH(name)             HOMEKIT_SERVICE(0x49, name)  // ON
#define HOMEKIT_OUTLET(name)             HOMEKIT_SERVICE(0x47, name)  // ON, OUTLET_IN_USE
#define HOMEKIT_FAN(name)                HOMEKIT_SERVICE(0x40, name)  // ON
#define HOMEKIT_TEMPERATURE_SENSOR(name) HOMEKIT_SERVICE(0x8A, name)  // TEMPERATURE
#define HOMEKIT_HUMIDITY_SENSOR(name)    HOMEKIT_SERVICE(0x82, name)  // HUMIDITY
#define HOMEKIT_LIGHT_SENSOR(name)       HOMEKIT_SERVICE(0x84, name)  // LUX
#define HOMEKIT_MOTION_SENSOR(name)      HOMEKIT_SERVICE(0x85, name)  // MOTION
#define HOMEKIT_OCCUPANCY_SENSOR(name)   HOMEKIT_SERVICE(0x86, name)  // OCCUPANCY
#define HOMEKIT_CONTACT_SENSOR(name)     HOMEKIT_SERVICE(0x80, name)  // CONTACT
#define HOMEKIT_LEAK_SENSOR(name)        HOMEKIT_SERVICE(0x83, name)  // LEAK
#define HOMEKIT_BUTTON(name)             HOMEKIT_SERVICE(0x89, name)  // PRESS
#define HOMEKIT_BATTERY(name)            HOMEKIT_SERVICE(0x96, name)  // BATTERY_LEVEL, CHARGING, LOW_BATTERY
#define HOMEKIT_GARAGE_DOOR(name)        HOMEKIT_SERVICE(0x41, name)  // DOOR_STATE, DOOR_TARGET, OBSTRUCTION
#define HOMEKIT_LOCK(name)               HOMEKIT_SERVICE(0x45, name)  // LOCK_STATE, LOCK_TARGET
#define HOMEKIT_BLIND(name)              HOMEKIT_SERVICE(0x8C, name)  // POSITION, POSITION_TARGET, MOVEMENT
// HEATING_STATE, HEATING_TARGET, TEMPERATURE, TEMPERATURE_TARGET, TEMPERATURE_UNIT
#define HOMEKIT_THERMOSTAT(name)         HOMEKIT_SERVICE(0x4A, name)

// ---- Characteristics ----------------------------------------------------------------------------

#define HOMEKIT_ON(id)            HOMEKIT_CHARACTERISTIC(0x25, id, HK_BOOL, HOMEKIT_CHANGED)
#define HOMEKIT_BRIGHTNESS(id)                                                                     \
    HOMEKIT_CHARACTERISTIC(0x08, id, HK_INT, HOMEKIT_CHANGED, .unit = HK_PERCENT, HOMEKIT_RANGE(i, 0, 100, 1))
#define HOMEKIT_HUE(id)                                                                            \
    HOMEKIT_CHARACTERISTIC(0x13, id, HK_FLOAT, HOMEKIT_CHANGED, .unit = HK_ARC_DEGREES, HOMEKIT_RANGE(f, 0, 360, 1))
#define HOMEKIT_SATURATION(id)                                                                     \
    HOMEKIT_CHARACTERISTIC(0x2F, id, HK_FLOAT, HOMEKIT_CHANGED, .unit = HK_PERCENT, HOMEKIT_RANGE(f, 0, 100, 1))
#define HOMEKIT_COLOR_TEMPERATURE(id) /* in mired */                                               \
    HOMEKIT_CHARACTERISTIC(0xCE, id, HK_UINT32, HOMEKIT_CHANGED, .value.i = 250, HOMEKIT_RANGE(i, 140, 500, 1))
#define HOMEKIT_OUTLET_IN_USE(id) HOMEKIT_CHARACTERISTIC(0x26, id, HK_BOOL, HOMEKIT_SHOWN)
#define HOMEKIT_SPEED(id)                                                                          \
    HOMEKIT_CHARACTERISTIC(0x29, id, HK_FLOAT, HOMEKIT_CHANGED, .unit = HK_PERCENT, HOMEKIT_RANGE(f, 0, 100, 1))
#define HOMEKIT_TEMPERATURE(id)                                                                    \
    HOMEKIT_CHARACTERISTIC(0x11, id, HK_FLOAT, HOMEKIT_SHOWN, .unit = HK_CELSIUS, HOMEKIT_RANGE(f, -40, 125, 0.1f))
#define HOMEKIT_HUMIDITY(id)                                                                       \
    HOMEKIT_CHARACTERISTIC(0x10, id, HK_FLOAT, HOMEKIT_SHOWN, .unit = HK_PERCENT, HOMEKIT_RANGE(f, 0, 100, 1))
#define HOMEKIT_LUX(id)                                                                            \
    HOMEKIT_CHARACTERISTIC(0x6B, id, HK_FLOAT, HOMEKIT_SHOWN, .unit = HK_LUX, .value.f = 0.0001f,  \
                           HOMEKIT_RANGE(f, 0.0001f, 100000, 0))
#define HOMEKIT_MOTION(id)        HOMEKIT_CHARACTERISTIC(0x22, id, HK_BOOL, HOMEKIT_SHOWN)
// Numbers with a meaning
#define HOMEKIT_STATE(type, id, what, highest)                                                     \
    HOMEKIT_CHARACTERISTIC(type, id, HK_UINT8, what, HOMEKIT_RANGE(i, 0, highest, 1))
#define HOMEKIT_OCCUPANCY(id)     HOMEKIT_STATE(0x71, id, HOMEKIT_SHOWN, 1)
#define HOMEKIT_CONTACT(id)       HOMEKIT_STATE(0x6A, id, HOMEKIT_SHOWN, 1)  // 1 = open
#define HOMEKIT_LEAK(id)          HOMEKIT_STATE(0x70, id, HOMEKIT_SHOWN, 1)
// 0 = single, 1 = double, 2 = long press. Each homekit_set() is a press
#define HOMEKIT_PRESS(id)         HOMEKIT_STATE(0x73, id, HOMEKIT_SHOWN | HK_EVENT_ONLY, 2)
#define HOMEKIT_BATTERY_LEVEL(id)                                                                  \
    HOMEKIT_CHARACTERISTIC(0x68, id, HK_UINT8, HOMEKIT_SHOWN, .unit = HK_PERCENT, HOMEKIT_RANGE(i, 0, 100, 1))
#define HOMEKIT_CHARGING(id)      HOMEKIT_STATE(0x8F, id, HOMEKIT_SHOWN, 2)  // no, yes, can't be charged
#define HOMEKIT_LOW_BATTERY(id)   HOMEKIT_STATE(0x79, id, HOMEKIT_SHOWN, 1)
// Open, closed, opens, closes, stopped
#define HOMEKIT_DOOR_STATE(id)    HOMEKIT_STATE(0x0E, id, HOMEKIT_SHOWN, 4)
#define HOMEKIT_DOOR_TARGET(id)   HOMEKIT_STATE(0x32, id, HOMEKIT_CHANGED | HK_TIMED, 1)  // open, closed
#define HOMEKIT_OBSTRUCTION(id)   HOMEKIT_CHARACTERISTIC(0x24, id, HK_BOOL, HOMEKIT_SHOWN)
#define HOMEKIT_LOCK_STATE(id)    HOMEKIT_STATE(0x1D, id, HOMEKIT_SHOWN, 3)  // open, locked, jammed, unknown
#define HOMEKIT_LOCK_TARGET(id)   HOMEKIT_STATE(0x1E, id, HOMEKIT_CHANGED | HK_TIMED, 1)
#define HOMEKIT_POSITION(id)      /* 100 = open */                                                 \
    HOMEKIT_CHARACTERISTIC(0x6D, id, HK_UINT8, HOMEKIT_SHOWN, .unit = HK_PERCENT, HOMEKIT_RANGE(i, 0, 100, 1))
#define HOMEKIT_POSITION_TARGET(id)                                                                \
    HOMEKIT_CHARACTERISTIC(0x7C, id, HK_UINT8, HOMEKIT_CHANGED, .unit = HK_PERCENT, HOMEKIT_RANGE(i, 0, 100, 1))
#define HOMEKIT_MOVEMENT(id)      HOMEKIT_STATE(0x72, id, HOMEKIT_SHOWN, 2)  // closes, opens, stopped
#define HOMEKIT_HEATING_STATE(id) HOMEKIT_STATE(0x0F, id, HOMEKIT_SHOWN, 2)  // off, heats, cools
#define HOMEKIT_HEATING_TARGET(id) HOMEKIT_STATE(0x33, id, HOMEKIT_CHANGED, 3)  // off, heat, cool, automatic
#define HOMEKIT_TEMPERATURE_TARGET(id)                                                             \
    HOMEKIT_CHARACTERISTIC(0x35, id, HK_FLOAT, HOMEKIT_CHANGED, .unit = HK_CELSIUS, .value.f = 20, \
                           HOMEKIT_RANGE(f, 10, 38, 0.1f))
#define HOMEKIT_TEMPERATURE_UNIT(id) HOMEKIT_STATE(0x36, id, HOMEKIT_CHANGED, 1)  // Celsius, Fahrenheit

// ---- The accessory ------------------------------------------------------------------------------

typedef struct {
    const char *name;    // as the phone shows it before pairing
    uint16_t category;   // its picture there, HOMEKIT_CATEGORY_...
    const char *code;    // "123-45-678", to type in. Each device should have its own, and nobody else may see it
    const char *setup_id;  // 4 of 0-9 and A-Z, for a QR code. NULL = none
    const char *manufacturer, *model, *serial, *firmware;  // NULL = something is filled in. firmware: "1.0.0"
    const homekit_item_t *items;
    size_t count;
} homekit_accessory_t;

enum {
    HOMEKIT_CATEGORY_OTHER = 1,
    HOMEKIT_CATEGORY_FAN = 3,
    HOMEKIT_CATEGORY_GARAGE_DOOR = 4,
    HOMEKIT_CATEGORY_LIGHTBULB = 5,
    HOMEKIT_CATEGORY_LOCK = 6,
    HOMEKIT_CATEGORY_OUTLET = 7,
    HOMEKIT_CATEGORY_SWITCH = 8,
    HOMEKIT_CATEGORY_THERMOSTAT = 9,
    HOMEKIT_CATEGORY_SENSOR = 10,
    HOMEKIT_CATEGORY_BLIND = 14,
    HOMEKIT_CATEGORY_BUTTON = 15,
};

// Makes the table for the chip, with the services that every accessory has. 0, or EINVAL (something in the
// description makes no sense), ENOSPC (more than HK_SERVICES, HK_CHARACTERISTICS or HK_TEXT_BYTES)
int homekit_table(const homekit_accessory_t *a, hk_table_t *t);
