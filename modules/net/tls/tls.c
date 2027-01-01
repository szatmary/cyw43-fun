// SPDX-License-Identifier: MIT
// TLS on the Pico: names, roots and random numbers for the chip, see ../chip/tls.c.
#include <string.h>
#include "cyw/oscillator.h"
#include "../socket.h"
#include "cyw_tls.h"
#include "tls_roots.h"

static const tls_root_t *trusted = roots;
static uint32_t trusted_count = sizeof roots / sizeof roots[0];
static uint32_t trust;     // another number for each set
static uint32_t answered;  // net_root_t.number
static bool seeded;

void cyw_tls_roots(const tls_root_t *table, uint32_t count) {
    trusted = table;
    trusted_count = count;
    trust++;
}

int cyw_tls_time(uint32_t now) {
    int r = 0, e = cyw_net_chip_tls_time(now, &r);
    return net_outcome(e, r);
}

// All keys come from it. pico_rand is not made for that: on the RP2040 it has 64 bits of an oscillator, which are
// not all good, and a generator that can be calculated backwards
static int seed(void) {
    uint32_t bits[NET_TLS_SEED_BYTES / 4];
    bool good = oscillator(bits, NET_TLS_SEED_BYTES * 8);
    int e = good ? cyw_net_chip_tls_seed((const uint8_t *)bits) : 0;
    memset(bits, 0, sizeof bits);
    __asm volatile("" : : "r"(bits) : "memory");  // keeps the clearing
    seeded = good && !e;
    return seeded ? 0 : net_fail(EIO);
}

int net_tls_name(int fd, const char *name, uint32_t bytes) {
    static const char good[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_";
    char padded[CYW_NET_NAME] = {0};
    if (bytes && !name[bytes - 1])
        bytes--;
    if (bytes >= sizeof padded)
        return net_fail(ENAMETOOLONG);
    memcpy(padded, name, bytes);
    if (!bytes || strspn(padded, good) != bytes)
        return net_fail(EINVAL);
    if (!seeded && seed())
        return -1;
    int r = 0, e = cyw_net_chip_tls_name(fd, padded, trust, &r);
    return net_outcome(e, r);
}

int net_tls_serve(void) {
    uint8_t key[NET_KEY_BYTES] = {0};
    net_root_t q;
    if (cyw_net_chip_read_root(&q))
        return net_fail(EIO);
    if (q.number == answered)
        return 0;
    uint32_t bytes = 0;
    for (uint32_t i = 0; i < trusted_count && !bytes; i++)
        if (!memcmp(trusted[i].name, q.name, sizeof q.name) && !q.index--) {
            bytes = trusted[i].bytes;
            if (bytes > sizeof key)
                return net_fail(EMSGSIZE);
            memcpy(key, trusted[i].key, bytes);
        }
    if (cyw_net_chip_tls_root(q.number, bytes, key))
        return net_fail(EIO);
    answered = q.number;
    return 0;
}
