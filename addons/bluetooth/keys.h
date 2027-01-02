// SPDX-License-Identifier: MIT
#pragma once
#include "cyw_bt_types.h"

// The keys in the flash. What the chip has is read and written with the functions of its program.
int cyw_bt_keys_load(void);  // flash to chip. 0, or -1 and errno
int cyw_bt_keys_keep(void);  // chip to flash, if they have changed and the chip is done with it
