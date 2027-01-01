// SPDX-License-Identifier: MIT
// Checks what the program gives to esphome_open() and packs it for the chip. Without hardware, so that it can be tested.
#pragma once
#include "cyw_esphome.h"

// All return 0 or an errno
int esphome_pack_device(esphome_setup_t *to, const esphome_device_info_t *from);  // not mac and seed
int esphome_pack_entity(esphome_entity_setup_t *to, const esphome_entity_t *from);
