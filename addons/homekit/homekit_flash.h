// SPDX-License-Identifier: MIT
// Where HomeKit keeps its keys and pairings: a record of fixed size that survives a power cut at
// any moment. homekit_flash does it in the flash of the Pico. Anything else, such as an EEPROM,
// needs these two functions.
//
// homekit_flash is a record of pico/store/cyw_store.h, which says where it is, what a write stops
// and what the second core has to do for it.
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

#ifdef __cplusplus
}
#endif
