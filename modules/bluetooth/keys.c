// SPDX-License-Identifier: MIT
// Keeps the keys of bonded devices in two sectors of the flash, which take turns: a power failure
// during a write leaves the older one.
#include <errno.h>
#include <string.h>
#include "hardware/flash.h"
#include "pico/flash.h"
#include "pico/stdlib.h"
#include "keys.h"
#include "program.h"

// The end of the flash. On an RP2350 its last sector can be lost when a UF2 file is loaded (erratum E10)
#ifndef CYW_BT_KEYS_AT
#if PICO_RP2350
#define CYW_BT_KEYS_AT (PICO_FLASH_SIZE_BYTES - 3 * FLASH_SECTOR_SIZE)
#else
#define CYW_BT_KEYS_AT (PICO_FLASH_SIZE_BYTES - 2 * FLASH_SECTOR_SIZE)
#endif
#endif

enum { MAGIC = 0x424b5943, SETTLED_MS = 300 };

typedef struct {
    uint32_t magic, number, crc, used;  // crc: of the rest
    uint8_t data[CYW_BT_KEY_BYTES];
} saved_t;

static union {
    saved_t s;
    uint8_t pages[(sizeof(saved_t) + FLASH_PAGE_SIZE - 1) / FLASH_PAGE_SIZE * FLASH_PAGE_SIZE];
} copy;
_Static_assert(sizeof copy <= FLASH_SECTOR_SIZE, "");

static uint32_t number, kept, last;
static uint64_t last_at;

static uint32_t crc_of(const saved_t *s) {
    const uint8_t *p = (const uint8_t *)&s->used, *end = (const uint8_t *)(s + 1);
    uint32_t c = ~0u;
    while (p < end) {
        c ^= *p++;
        for (int i = 0; i < 8; i++)
            c = c >> 1 ^ (c & 1 ? 0xedb88320 : 0);
    }
    return ~c;
}

static const saved_t *sector(uint32_t i) {
    return (const saved_t *)(XIP_BASE + CYW_BT_KEYS_AT + i % 2 * FLASH_SECTOR_SIZE);
}

int cyw_bt_keys_load(void) {
    static bt_keys_t keys;
    const saved_t *best = NULL;
    for (int i = 0; i < 2; i++) {
        const saved_t *s = sector(i);
        if (s->magic == MAGIC && s->crc == crc_of(s) && (!best || (int32_t)(s->number - best->number) > 0))
            best = s;
    }
    memset(&keys, 0, sizeof keys);
    if (best) {
        number = best->number;
        keys.used = best->used;
        memcpy(keys.data, best->data, sizeof keys.data);
    }
    kept = last = 0;
    if (CHIP(_write_bt_keys)(&keys)) {
        errno = EIO;
        return -1;
    }
    return 0;
}

static void write(void *unused) {
    uint32_t at = CYW_BT_KEYS_AT + number % 2 * FLASH_SECTOR_SIZE;
    flash_range_erase(at, FLASH_SECTOR_SIZE);
    flash_range_program(at, copy.pages, sizeof copy.pages);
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
    memset(&copy, 0, sizeof copy);
    copy.s.magic = MAGIC;
    copy.s.number = ++number;
    copy.s.used = keys.used;
    memcpy(copy.s.data, keys.data, sizeof keys.data);
    copy.s.crc = crc_of(&copy.s);
    if (flash_safe_execute(write, NULL, 1000) != PICO_OK || memcmp(sector(number), &copy, sizeof copy)) {
        errno = EIO;  // the other core runs without flash_safe_execute_core_init(), or the flash is worn out
        return -1;
    }
    kept = changes;
    return 0;
}
