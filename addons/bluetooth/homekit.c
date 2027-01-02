// SPDX-License-Identifier: MIT
// HomeKit over Bluetooth on the Pico, the functions of ../homekit/cyw_homekit.h: hands the
// description and the pairings to the chip, and gets its events, see chip/homekit.c.
#include <string.h>
#include "pico/stdlib.h"
#define CYW_NET_NO_POSIX_NAMES
#include "cyw_bt.h"
#include "../../firmware/crypto/monocypher.h"
#include "../../pico/random/cyw_random.h"
#include "homekit_pico.h"
#include "program.h"

static const homekit_storage_t *storage;
static int home = -1;

static union {  // too large for the stack
    hk_table_t table;
    hk_store_t store;
} shared;

static int fail(int e) {
    errno = e;
    return -1;
}

static int outcome(int bus, int result) {  // as in bt.c
    return bus ? fail(EIO) : result < 0 ? fail(-result) : result;
}

static int check(int fd) {
    return fd >= 0 && fd == home ? 0 : fail(EBADF);
}

// ---- Start --------------------------------------------------------------------------------------

static int put(uint32_t at, const void *data, uint32_t bytes) {
    homekit_part_t part;
    for (uint32_t done = 0, n; done < bytes; done += n) {
        int r = 0;
        n = MIN(bytes - done, sizeof part.data);
        memcpy(part.data, (const uint8_t *)data + done, n);
        if (outcome(CHIP(_bt_homekit_part)(at + done, n, &part, &r), r) < 0)
            return -1;
    }
    return 0;
}

static int start(const homekit_accessory_t *accessory) {
    uint8_t random[CYW_RANDOM_BYTES];
    int e = homekit_table(accessory, &shared.table), slot = 0;
    if (e)
        return fail(e);
    if (put(0, &shared.table, sizeof shared.table))
        return -1;
    memset(&shared, 0, sizeof shared);
    if (storage->load(&shared.store, sizeof shared.store) < 0 ||
        put(sizeof shared.table, &shared.store, sizeof shared.store))
        return -1;
    if (!cyw_random(random))
        return fail(EIO);
    slot = outcome(CHIP(_bt_homekit_begin)(random, &slot), slot);
    crypto_wipe(random, sizeof random);
    return slot < 0 ? -1 : cyw_bt_adopt(slot);
}

int homekit_open(const homekit_accessory_t *accessory, const homekit_storage_t *where) {
    if (home >= 0)
        return fail(EBUSY);
    storage = where;
    home = start(accessory);
    memset(&shared, 0, sizeof shared);
    return home;
}

// ---- Events -------------------------------------------------------------------------------------

// Returns the number of the state that is in shared.store
static int get_store(uint32_t *number) {
    homekit_part_t part;
    for (uint32_t at = 0, now = 0; at < sizeof shared.store; at += sizeof part.data) {
        if (CHIP(_bt_homekit_store)(at, &part, &now))
            return fail(EIO);
        if (at && now != *number) {  // it has changed meanwhile: from the start
            at = -sizeof part.data;
            continue;
        }
        *number = now;
        memcpy((uint8_t *)&shared.store + at, part.data, MIN(sizeof part.data, sizeof shared.store - at));
    }
    return 0;
}

static int save(void) {
    uint32_t number = 0;
    if (get_store(&number))
        return -1;
    int failed = storage->save(&shared.store, sizeof shared.store), e = errno;
    memset(&shared, 0, sizeof shared);
    if (CHIP(_bt_homekit_saved)(number, failed))
        return fail(EIO);
    return failed ? fail(e) : 0;
}

int homekit_read(int fd, homekit_event_t *event) {
    homekit_news_t news;
    if (check(fd))
        return -1;
    do {
        if (cyw_bt_recv(fd, &news, sizeof news, 0) < 0 || (news.kind == HOMEKIT_NEWS_STORE && save()))
            return -1;
    } while (news.kind == HOMEKIT_NEWS_STORE);
    *event = homekit_event(&news);
    return 0;
}

// ---- Values -------------------------------------------------------------------------------------

static int set(int fd, int id, int32_t bits, bool is_float) {
    int r = 0;
    return check(fd) ? -1 : outcome(CHIP(_bt_homekit_set)(id, bits, is_float, &r), r);
}

int homekit_set(int fd, int id, int value) {
    return set(fd, id, value, false);
}

int homekit_set_float(int fd, int id, float value) {
    int32_t bits;
    memcpy(&bits, &value, sizeof bits);
    return set(fd, id, bits, true);
}

int homekit_paired(int fd) {
    bool r = false;
    return check(fd) ? -1 : outcome(CHIP(_bt_homekit_paired)(&r), r);
}
