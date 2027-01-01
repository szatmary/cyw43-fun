// SPDX-License-Identifier: MIT
#include "homekit_pico.h"
#include <errno.h>
#include <string.h>
#include "hardware/structs/rosc.h"
#include "pico/rand.h"
#include "pico/time.h"

static int fail(int e) {
    errno = e;
    return -1;
}

// The chip hashes this to 256 bits. Most of it are raw bits of the ring oscillator, far more than
// needed because they depend on each other; the rest comes from pico-sdk
int homekit_random(uint8_t to[HOMEKIT_RANDOM]) {
    enum { SDK = 32 };

    uint32_t ones = 0;
    for (int i = 0; i < HOMEKIT_RANDOM - SDK; i++)
        for (int bit = 0; bit < 8; bit++) {
            uint32_t b = rosc_hw->randombit & 1;
            to[i] = to[i] << 1 | b;
            ones += b;
            busy_wait_us(1);
        }
    for (int i = HOMEKIT_RANDOM - SDK; i < HOMEKIT_RANDOM; i += 8) {
        uint64_t x = get_rand_64();
        memcpy(to + i, &x, sizeof x);
    }
    uint32_t all = (HOMEKIT_RANDOM - SDK) * 8;
    return ones > all / 4 && ones < all / 4 * 3 ? 0 : fail(EIO);  // the oscillator stands still
}

homekit_event_t homekit_event(const homekit_news_t *news) {
    homekit_event_t e = {.id = news->id, .value = news->value, .number = news->value};
    if (news->is_float) {
        memcpy(&e.number, &news->value, sizeof e.number);
        e.value = e.number;
    }
    e.type = news->kind == HOMEKIT_NEWS_WRITTEN    ? HOMEKIT_WRITTEN
             : news->kind == HOMEKIT_NEWS_IDENTIFY ? HOMEKIT_IDENTIFY
                                                   : HOMEKIT_PAIRED;
    return e;
}

int homekit_forget(const homekit_storage_t *storage) {
    static const hk_store_t nothing;
    return storage->save(&nothing, sizeof nothing);
}
