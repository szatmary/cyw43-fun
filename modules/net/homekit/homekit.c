// SPDX-License-Identifier: MIT
// HomeKit on the Pico: hands the description and the pairings to the chip, and gets its events, see
// ../chip/homekit.c.
#include <string.h>
#include "../socket.h"
#include "cyw_homekit.h"
#include "hardware/structs/rosc.h"
#include "pico/rand.h"
#include "pico/time.h"

static const homekit_storage_t *storage;

static union {  // too large for the stack
    hk_table_t table;
    hk_store_t store;
    uint8_t random[HOMEKIT_RANDOM];
} shared;

static int check(int fd) {
    return net_valid(fd) && net_fds[fd].records == NET_HOMEKIT ? 0 : net_fail(EBADF);
}

// ---- Random numbers -----------------------------------------------------------------------------

// The chip hashes this to 256 bits. Most of it are raw bits of the ring oscillator, far more than
// needed because they depend on each other; the rest comes from pico-sdk
static int make_random(uint8_t to[HOMEKIT_RANDOM]) {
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
    return ones > all / 4 && ones < all / 4 * 3 ? 0 : net_fail(EIO);  // the oscillator stands still
}

// ---- Start --------------------------------------------------------------------------------------

static int put(int fd, const void *data, uint32_t bytes, bool first) {
    int r = 0;
    net_ring_write(fd, net_fds[fd].tx_in, data, bytes);
    net_fds[fd].tx_in += bytes;
    return net_tell(fd) ? -1 : net_outcome(cyw_net_chip_homekit_part(fd, first, &r), r);
}

static int give_all(int fd, const homekit_accessory_t *accessory) {
    int e = homekit_table(accessory, &shared.table);
    if (e)
        return net_fail(e);
    if (put(fd, &shared.table, sizeof shared.table, true))
        return -1;
    memset(&shared, 0, sizeof shared);
    if (storage->load(&shared.store, sizeof shared.store) < 0 || put(fd, &shared.store, sizeof shared.store, false))
        return -1;
    return make_random(shared.random) || put(fd, shared.random, sizeof shared.random, false) ? -1 : 0;
}

static int start(int fd, const homekit_accessory_t *accessory) {
    struct sockaddr_in any = {.sin_family = AF_INET, .sin_port = htons(HOMEKIT_PORT)};
    int one = 1, r = 0, e = give_all(fd, accessory);
    memset(&shared, 0, sizeof shared);
    if (e || net_outcome(cyw_net_chip_homekit_begin(fd, &r), r) < 0)
        return -1;
    net_fds[fd].records = NET_HOMEKIT;
    if (cyw_setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) ||
        cyw_bind(fd, (const struct sockaddr *)&any, sizeof any) || cyw_listen(fd, CYW_NET_SOCKETS))
        return -1;
    return net_outcome(cyw_net_chip_homekit_announce(fd, &r), r);
}

int homekit_open(const homekit_accessory_t *accessory, const homekit_storage_t *where) {
    int fd = cyw_socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    storage = where;
    if (!start(fd, accessory))
        return fd;
    int e = errno;
    cyw_closesocket(fd);
    return net_fail(e);
}

int homekit_forget(const homekit_storage_t *where) {
    memset(&shared, 0, sizeof shared);
    return where->save(&shared.store, sizeof shared.store);
}

// ---- Events -------------------------------------------------------------------------------------

static int save(int fd) {
    int number = 0, r = 0;
    if (net_outcome(cyw_net_chip_homekit_store(fd, &number), number) < 0)
        return -1;
    net_ring_read(fd, 0, &shared.store, sizeof shared.store);
    int failed = storage->save(&shared.store, sizeof shared.store), e = errno;
    memset(&shared, 0, sizeof shared);
    if (net_outcome(cyw_net_chip_homekit_saved(fd, number, failed, &r), r) < 0)
        return -1;
    return failed ? net_fail(e) : 0;
}

// 1 = there was none
static int next(int fd, homekit_event_t *event) {
    homekit_news_t news;
    int kind = 0;
    if (net_outcome(cyw_net_chip_homekit_next(fd, &news, &kind), kind) < 0)
        return -1;
    if (kind == HOMEKIT_NO_NEWS)
        return 1;
    *event = (homekit_event_t){.id = news.id, .value = news.value, .number = news.value};
    if (news.is_float) {
        memcpy(&event->number, &news.value, sizeof event->number);
        event->value = event->number;
    }
    event->type = kind == HOMEKIT_NEWS_WRITTEN    ? HOMEKIT_WRITTEN
                  : kind == HOMEKIT_NEWS_IDENTIFY ? HOMEKIT_IDENTIFY
                                                  : HOMEKIT_PAIRED;
    return 0;
}

int homekit_read(int fd, homekit_event_t *event) {
    if (check(fd))
        return -1;
    for (net_wait_t w = net_wait_begin(net_fds[fd].rx_timeout_ms);;) {
        net_status_t s;
        if (net_look(fd, &s))
            return -1;
        if (s.head & HOMEKIT_HAS_STORE && save(fd))
            return -1;
        if (s.head & HOMEKIT_HAS_NEWS) {
            int r = next(fd, event);
            if (r <= 0)
                return r;
        }
        if (net_fds[fd].nonblocking)
            return net_fail(EAGAIN);
        if (net_wait_more(&w, EAGAIN))
            return -1;
    }
}

// ---- Values -------------------------------------------------------------------------------------

static int set(int fd, int id, int32_t bits, bool is_float) {
    int r = 0;
    if (check(fd))
        return -1;
    return net_outcome(cyw_net_chip_homekit_set(fd, id, bits, is_float, &r), r);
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
    net_status_t s;
    return check(fd) || net_look(fd, &s) ? -1 : (int)s.reply;
}
