// SPDX-License-Identifier: MIT
// pico/store/store.c on memory that behaves like flash: programming can only clear bits, and a cut in an erase leaves
// anything. The power is cut at every byte of a write. Then its three users: HomeKit, the keys of Bluetooth, and the
// record of examples/wifi_setup.
#define _GNU_SOURCE  // memmem() with glibc
#include <errno.h>
#include <setjmp.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include "cyw_store.h"
#include "hardware/flash.h"
#include "homekit_flash.h"
#include "keys.h"
#include "pico/flash.h"
#include "program.h"

enum { KINDS = 3, MOST = 1600, SECTOR = 4096, FIRST = PICO_FLASH_SIZE_BYTES - 5 * SECTOR };

uint8_t *mock_flash;
char __flash_binary_end;  // below the memory from mmap()
bt_keys_t mock_chip_keys;
static jmp_buf power;
static int left = -1;  // bytes until the power cut, -1 = none
static int used;       // bytes erased and programmed
static bool forbidden;

static struct {
    uint8_t data[MOST];
    int bytes;
} now[KINDS + 1], next;

#define must(good) ((good) ? (void)0 : (fprintf(stderr, "tests/store/flash.c:%d: %s\n", __LINE__, #good), exit(1)))

static void use(void) {
    used++;
    if (left >= 0 && !left--)
        longjmp(power, 1);
}

void flash_range_erase(uint32_t offset, size_t bytes) {
    must(!(offset % SECTOR) && !(bytes % SECTOR) && offset >= FIRST && offset + bytes <= FIRST + 2 * SECTOR);
    for (size_t i = 0; i < bytes; i++) {
        use();
        mock_flash[offset + i] = rand();  // in between it can be anything
    }
    memset(mock_flash + offset, 0xff, bytes);
}

void flash_range_program(uint32_t offset, const uint8_t *data, size_t bytes) {
    must(!(offset % 256) && !(bytes % 256) && offset >= FIRST && offset + bytes <= FIRST + 2 * SECTOR);
    for (size_t i = 0; i < bytes; i++) {
        use();
        mock_flash[offset + i] &= data[i];
    }
}

int flash_safe_execute(void (*f)(void *), void *arg, uint32_t ms) {
    if (forbidden)
        return PICO_ERROR_NOT_PERMITTED;
    f(arg);
    return PICO_OK;
}

uint32_t cyw_r32(uint32_t address) {
    return mock_chip_keys.changes;
}

int cyw_bt_chip_write_bt_keys(const bt_keys_t *keys) {
    mock_chip_keys = *keys;
    return 0;
}

int cyw_bt_chip_read_bt_keys(bt_keys_t *keys) {
    *keys = mock_chip_keys;
    return 0;
}

static void is_as_known(void) {
    uint8_t seen[MOST];
    for (int kind = 1; kind <= KINDS; kind++) {
        must(cyw_store_get(kind, kind, seen, sizeof seen) == now[kind].bytes);
        must(!memcmp(seen, now[kind].data, now[kind].bytes));
    }
}

// A cut at every byte of a change of one kind: afterwards it has the old or the new record, and the others are untouched
static void change_with_cuts(int kind, int bytes) {
    for (int cut = 0;; cut++) {
        next.bytes = bytes;
        for (int i = 0; i < bytes; i++)
            next.data[i] = rand();
        left = cut;
        bool whole = !setjmp(power);
        if (whole)
            must(!cyw_store_set(kind, kind, next.data, bytes));
        left = -1;
        uint8_t seen[MOST];
        int n = cyw_store_get(kind, kind, seen, sizeof seen);
        bool is_next = n == bytes && !memcmp(seen, next.data, bytes);
        must(is_next || (!whole && n == now[kind].bytes && !memcmp(seen, now[kind].data, n)));
        if (is_next)
            now[kind] = next;
        is_as_known();
        if (whole)
            break;
    }
}

static bool in_flash(const void *bytes, size_t n) {
    return memmem(mock_flash + FIRST, 2 * SECTOR, bytes, n);
}

// The checksum of a sector that the test has changed
static void sign(uint32_t *sector) {
    uint8_t *p = (uint8_t *)sector;
    uint32_t crc = ~0u;
    for (uint32_t i = 0; i < 16 + sector[2]; i += i == 11 ? 5 : 1) {
        crc ^= p[i];
        for (int bit = 0; bit < 8; bit++)
            crc = crc >> 1 ^ (crc & 1 ? 0xedb88320 : 0);
    }
    sector[3] = ~crc;
}

static void the_store(void) {
    uint8_t seen[MOST], big[2000] = {1};
    must(cyw_store_get(1, 1, seen, sizeof seen) == 0);
    must(!cyw_store_set(1, 1, NULL, 0) && !used);  // nothing to remove
    change_with_cuts(1, 98);
    change_with_cuts(2, 1100);
    change_with_cuts(3, 1537);  // not a multiple of 4
    for (int kind = 1; kind <= KINDS; kind++)
        change_with_cuts(kind, now[kind].bytes);
    change_with_cuts(2, 7);  // shorter, longer, gone, back
    change_with_cuts(2, 1100);
    change_with_cuts(1, 0);
    change_with_cuts(1, 98);

    used = 0;
    must(!cyw_store_set(1, 1, now[1].data, 98) && !used);  // what is there already costs no write

    // Removing leaves no copy, not even the one of the write before
    uint8_t secret[98];
    memcpy(secret, now[1].data, sizeof secret);
    must(in_flash(secret, sizeof secret));
    must(!cyw_store_set(1, 1, NULL, 0) && !in_flash(secret, sizeof secret));
    now[1].bytes = 0;
    is_as_known();
    change_with_cuts(1, 98);

    // Full: nothing changes
    must(cyw_store_set(9, 1, big, sizeof big) == -1 && errno == ENOSPC);
    must(cyw_store_set(9, 1, big, SECTOR + 1) == -1 && errno == EINVAL);
    must(cyw_store_set(0, 1, big, 4) == -1 && errno == EINVAL && cyw_store_set(256, 1, big, 4) == -1);
    is_as_known();
    must(cyw_store_get(2, 2, seen, 1099) == -1 && errno == EMSGSIZE);

    // The record of a newer program: not there for us, kept when other kinds change, replaced when we set its kind
    must(!cyw_store_set(9, 7, "new", 4) && cyw_store_get(9, 1, seen, sizeof seen) == 0);
    change_with_cuts(2, 1100);
    must(cyw_store_get(9, 7, seen, sizeof seen) == 4 && !strcmp((char *)seen, "new"));
    must(!cyw_store_set(9, 1, "old", 4) && cyw_store_get(9, 7, seen, sizeof seen) == 0);
    must(cyw_store_get(9, 1, seen, sizeof seen) == 4 && !strcmp((char *)seen, "old"));
    must(!cyw_store_set(9, 1, NULL, 0));

    // The newer sector damaged: the older one counts, with what it had. Both damaged: empty, and usable
    uint32_t *a = (uint32_t *)(mock_flash + FIRST), *b = a + SECTOR / 4;
    bool second = (int32_t)(b[1] - a[1]) > 0;
    change_with_cuts(3, 1537);
    (second ? a : b)[100] ^= 1;  // the one just written
    must(cyw_store_get(3, 3, seen, sizeof seen) == 1537 && memcmp(seen, now[3].data, 1537));
    (second ? b : a)[3] ^= 0x100;
    for (int kind = 1; kind <= KINDS; kind++) {
        must(cyw_store_get(kind, kind, seen, sizeof seen) == 0);
        now[kind].bytes = 0;
    }
    change_with_cuts(1, 98);

    // Lengths that lie, with a checksum that fits, must not lead out of the sector
    must(!cyw_store_erase() && cyw_store_get(1, 1, seen, sizeof seen) == 0);
    must(!cyw_store_set(1, 1, now[1].data, 98));  // in the first sector, as both were empty
    must(a[0] != ~0u && b[0] == ~0u);
    a[2] = 0xfffffff0;
    must(cyw_store_get(1, 1, seen, sizeof seen) == 0);
    a[2] = 104;
    is_as_known();
    ((uint16_t *)a)[9] = 2000;  // of the record
    sign(a);
    must(cyw_store_get(1, 1, seen, sizeof seen) == 0);
    ((uint16_t *)a)[9] = 98;
    sign(a);
    is_as_known();

    // Numbers that wrap: the one after 0xffffffff is the newer
    a[1] = 0xffffffff;
    sign(a);
    is_as_known();
    for (uint32_t number = 0; number < 2; number++) {
        now[1].data[0]++;
        must(!cyw_store_set(1, 1, now[1].data, 98) && (number ? a : b)[1] == number);
        is_as_known();
    }

    forbidden = true;
    must(cyw_store_set(1, 1, big, 98) == -1 && errno == EPERM);
    must(cyw_store_erase() == -1 && errno == EPERM);
    forbidden = false;
    is_as_known();
    must(!cyw_store_erase() && cyw_store_get(1, 1, seen, sizeof seen) == 0);
    for (uint32_t i = 0; i < 2 * SECTOR; i++)
        must(mock_flash[FIRST + i] == 0xff);
}

// The program keeps the keys of bonded devices, here in the flash: see cyw_bt_bonds_t
static int bonds_load(void *data, size_t room) {
    return cyw_store_get(CYW_STORE_BONDS, 1, data, room);
}

static int bonds_save(const void *data, size_t bytes) {
    return cyw_store_set(CYW_STORE_BONDS, 1, data, bytes);
}

static const cyw_bt_bonds_t bonds_in_store = {bonds_load, bonds_save};

static void the_users(void) {
    enum { RECORD = 1100 };
    static uint8_t pairings[RECORD], seen[RECORD];
    cyw_store_wifi_t home = {"name", "password"}, stored;

    must(homekit_flash.load(seen, RECORD) == 0);
    for (int i = 0; i < RECORD; i++)
        pairings[i] = rand();
    must(!homekit_flash.save(pairings, RECORD) && homekit_flash.load(seen, RECORD) == 1 && !memcmp(seen, pairings, RECORD));
    seen[0] = 1;
    must(homekit_flash.load(seen, 20) == 0 && !seen[0]);          // a record of another size is none
    must(homekit_flash.load(seen, RECORD - 4) == 0 && !seen[0]);
    must(homekit_flash.save(pairings, 4090) == -1 && errno == ENOSPC);
    forbidden = true;
    pairings[0]++;
    must(homekit_flash.save(pairings, RECORD) == -1 && errno == EPERM);
    forbidden = false;

    must(!cyw_bt_keys_load(&bonds_in_store) && !mock_chip_keys.used);  // no keys yet
    mock_chip_keys.changes = 2;
    mock_chip_keys.used = 300;
    for (int i = 0; i < 300; i++)
        mock_chip_keys.data[i] = rand();
    bt_keys_t bonds = mock_chip_keys;
    used = 0;
    for (int i = 0; i < 400000 && !used; i++)  // it waits 300 ms, which are 300000 calls of the clock here
        must(!cyw_bt_keys_keep());
    must(used);
    mock_chip_keys.changes = 3;  // the chip writes: not now
    mock_chip_keys.data[0]++;
    used = 0;
    for (int i = 0; i < 400000; i++)
        must(!cyw_bt_keys_keep() && !used);
    memset(&mock_chip_keys, 1, sizeof mock_chip_keys);
    must(!cyw_bt_keys_load(&bonds_in_store) && mock_chip_keys.used == 300 && !memcmp(mock_chip_keys.data, bonds.data, sizeof bonds.data));

    must(!cyw_store_set(CYW_STORE_WIFI, 1, &home, sizeof home));
    must(cyw_store_get(CYW_STORE_WIFI, 1, &stored, sizeof stored) == sizeof stored && !memcmp(&home, &stored, sizeof home));

    // All three are there together, and forgetting the network takes nothing else
    must(!cyw_store_set(CYW_STORE_WIFI, 1, NULL, 0) && !in_flash("password", 8));
    pairings[0]--;
    must(homekit_flash.load(seen, RECORD) == 1 && !memcmp(seen, pairings, RECORD));
    must(!cyw_bt_keys_load(&bonds_in_store) && mock_chip_keys.used == 300 && !memcmp(mock_chip_keys.data, bonds.data, sizeof bonds.data));
}

int main(void) {
    mock_flash = mmap(NULL, PICO_FLASH_SIZE_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    must(mock_flash != MAP_FAILED);
    memset(mock_flash, 0xff, PICO_FLASH_SIZE_BYTES);
    the_store();
    the_users();
}
