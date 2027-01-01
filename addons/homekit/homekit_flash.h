// SPDX-License-Identifier: MIT
// Where HomeKit keeps its keys and pairings: a record of fixed size that survives a power cut at
// any moment. homekit_flash does it in the flash of the Pico. Anything else, such as an EEPROM,
// needs these two functions.
//
// homekit_flash writes two sectors in turn, each time with a number and a checksum, so the last
// good record is always there. Writing needs the program to leave the flash alone for a while:
// interrupts are off for the time of an erase, which is typically 50 ms and can be 400 ms. A
// program on the second core must have called flash_safe_execute_core_init() from pico-sdk, or
// saving fails with EPERM.
#pragma once
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    int (*load)(void *data, size_t bytes);  // 1 = loaded, 0 = nothing was ever saved, -1 and errno
    int (*save)(const void *data, size_t bytes);  // 0, or -1 and errno. Returns when it is safe
} homekit_storage_t;

extern const homekit_storage_t homekit_flash;

// Place of the two sectors, counted from the start of the flash. Behind them are the ones that
// pico-sdk uses for Bluetooth, and for the RP2350
#ifndef HOMEKIT_FLASH_OFFSET
#define HOMEKIT_FLASH_OFFSET (PICO_FLASH_SIZE_BYTES - 5 * 4096)
#endif

#ifdef __cplusplus
}
#endif
