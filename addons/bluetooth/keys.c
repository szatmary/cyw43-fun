// SPDX-License-Identifier: MIT
// Passes the keys of bonded devices between the chip and the program. Where they stay without power is the program's choice.
#include <errno.h>
#include <stddef.h>
#include <string.h>
#include "keys.h"
#include "pico/stdlib.h"
#include "program.h"

enum { SETTLED_MS = 300, HEAD = offsetof(bt_keys_t, data) - offsetof(bt_keys_t, used) };
_Static_assert(sizeof(bt_keys_t) - offsetof(bt_keys_t, used) == CYW_BT_BONDS_MAX, "the record of the program");

static const cyw_bt_bonds_t *bonds;
static uint32_t kept, last;
static uint64_t last_at;

// The record: `used` and that many bytes of the data
int cyw_bt_keys_load(const cyw_bt_bonds_t *from) {
    static bt_keys_t keys;
    memset(&keys, 0, sizeof keys);
    bonds = from;
    int n = bonds ? bonds->load(&keys.used, CYW_BT_BONDS_MAX) : 0;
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
    if (!bonds)
        return 0;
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
    if (bonds->save(&keys.used, HEAD + keys.used))
        return -1;
    kept = changes;
    return 0;
}
