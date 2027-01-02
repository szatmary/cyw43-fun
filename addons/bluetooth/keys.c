// SPDX-License-Identifier: MIT
// Keeps the keys of bonded devices in the flash, as a record of pico/store/cyw_store.h: a power failure during a
// write leaves the older ones.
#include <errno.h>
#include <stddef.h>
#include <string.h>
#include "cyw_store.h"
#include "keys.h"
#include "pico/stdlib.h"
#include "program.h"

enum { VERSION = 1, SETTLED_MS = 300, HEAD = offsetof(bt_keys_t, data) - offsetof(bt_keys_t, used) };

static uint32_t kept, last;
static uint64_t last_at;

// In the flash: `used` and that many bytes of the data
int cyw_bt_keys_load(void) {
    static bt_keys_t keys;
    memset(&keys, 0, sizeof keys);
    int n = cyw_store_get(CYW_STORE_BONDS, VERSION, &keys.used, sizeof keys - offsetof(bt_keys_t, used));
    if (n < 0)
        return -1;
    if (n != (int)(HEAD + keys.used))
        memset(&keys, 0, sizeof keys);
    kept = last = 0;
    if (CHIP(_write_bt_keys)(&keys)) {
        errno = EIO;
        return -1;
    }
    return 0;
}

int cyw_bt_keys_keep(void) {
    static bt_keys_t keys;
    uint32_t changes = cyw_r32(CHIP(_bt_keys));
    if (changes != last) {
        last = changes;
        last_at = time_us_64();
    }
    // Pairing changes several of them in a row. Odd: the chip writes just now
    if (changes == kept || changes & 1 || time_us_64() - last_at < SETTLED_MS * 1000)
        return 0;
    if (CHIP(_read_bt_keys)(&keys)) {
        errno = EIO;
        return -1;
    }
    if (keys.changes != changes || cyw_r32(CHIP(_bt_keys)) != changes)
        return 0;  // again next time
    if (keys.used > sizeof keys.data) {
        errno = EIO;
        return -1;
    }
    if (cyw_store_set(CYW_STORE_BONDS, VERSION, &keys.used, HEAD + keys.used))
        return -1;
    kept = changes;
    return 0;
}
