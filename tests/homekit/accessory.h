// SPDX-License-Identifier: MIT
// The accessory of the tests on a PC.
#pragma once
#include "homekit_items.h"

enum { LAMP, LEVEL, HUE, TEMPERATURE, LOCK, LOCK_TARGET, PRESS, MIREDS };

static const homekit_item_t items[] = {
    HOMEKIT_LIGHTBULB("Lamp"),         HOMEKIT_ON(LAMP),
    HOMEKIT_BRIGHTNESS(LEVEL),         HOMEKIT_HUE(HUE),
    HOMEKIT_COLOR_TEMPERATURE(MIREDS), HOMEKIT_TEMPERATURE_SENSOR("Room \"1\" \xc3\xa4"),
    HOMEKIT_TEMPERATURE(TEMPERATURE),  HOMEKIT_LOCK("Door"),
    HOMEKIT_LOCK_STATE(LOCK),          HOMEKIT_LOCK_TARGET(LOCK_TARGET),
    HOMEKIT_BUTTON("Button"),          HOMEKIT_PRESS(PRESS),
};
static const homekit_accessory_t accessory = {
    .name = "Test lamp",
    .category = HOMEKIT_CATEGORY_LIGHTBULB,
    .code = "482-17-593",
    .setup_id = "CY43",
    .items = items,
    .count = sizeof items / sizeof items[0],
};
