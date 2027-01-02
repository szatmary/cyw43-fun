// SPDX-License-Identifier: MIT
// For tests/store/flash.c: the chip that addons/bluetooth/keys.c talks to, which is a variable here.
#pragma once
#include <stdint.h>
#include "cyw_bt_types.h"

extern bt_keys_t mock_chip_keys;
uint32_t cyw_r32(uint32_t address);
