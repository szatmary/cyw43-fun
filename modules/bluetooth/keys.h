// SPDX-License-Identifier: MIT
#pragma once
#include "cyw_bt_types.h"

// The end of the flash. On an RP2350 its last sector can be lost when a UF2 file is loaded (erratum E10)
#ifndef CYW_BT_KEYS_AT
#if PICO_RP2350
#define CYW_BT_KEYS_AT (PICO_FLASH_SIZE_BYTES - 3 * FLASH_SECTOR_SIZE)
#else
#define CYW_BT_KEYS_AT (PICO_FLASH_SIZE_BYTES - 2 * FLASH_SECTOR_SIZE)
#endif
#endif

// The keys in the flash. What the chip has is read and written with the functions of its program.
int cyw_bt_keys_load(void);  // flash to chip. 0, or -1 and errno
int cyw_bt_keys_keep(void);  // chip to flash, if they have changed and the chip is done with it
