// SPDX-License-Identifier: MIT
#pragma once
#include "cyw/program.h"

enum { cyw_bt_chip_bt_keys = 1 };
int cyw_bt_chip_write_bt_keys(const bt_keys_t *keys);
int cyw_bt_chip_read_bt_keys(bt_keys_t *keys);
