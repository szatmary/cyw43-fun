// SPDX-License-Identifier: MIT
// TLS on the Pico: names, roots and random numbers for the chip, see firmware/tls and firmware/lwip/tls.c, and the text of records that are
// not complete.
#include <string.h>
#include "../../firmware/crypto/monocypher.h"
#include "../random/cyw_random.h"
#include "../sockets/socket.h"
#include "cyw_tls.h"
#include "tls_roots.h"

static const tls_root_t *trusted = roots;
static uint32_t trusted_count = sizeof roots / sizeof roots[0];
static uint32_t trust;     // another number for each set
static uint32_t answered;  // net_question_t.number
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

_Static_assert((int)NET_TLS_SEED_BYTES == (int)CYW_RANDOM_BYTES, "");

static int seed(void) {  // all keys come from it
    uint8_t random[CYW_RANDOM_BYTES];
    seeded = cyw_random(random) && !cyw_net_chip_tls_seed(random);
    crypto_wipe(random, sizeof random);
    return seeded ? 0 : net_fail(EIO);
}

#ifdef CYW_NET_TIGHT
static int take_hold(int fd) {
    return 0;  // only text that is checked comes here
}
int net_tls_collect(int fd, const net_status_t *s) {
    return 0;
}
uint32_t net_tls_held(int fd) {
    return 0;
}
uint32_t net_tls_read(int fd, void *to, uint32_t n, bool peek) {
    return 0;
}
void net_tls_forget(int fd) {}
#else
// ---- Text that may be forged --------------------------------------------------------------------
// A record has up to 16 KB, and only its end tells if it is genuine. What the ring in the chip has no room for waits
// here. Every connection has a buffer of its own: in a shared one a server that stops in the middle of a record would
// hold up the other connections.

enum { HOLD_BYTES = MAX(16384 - CYW_NET_RX_BYTES, 1) };  // 1: none, the ring is large enough
static uint8_t holds[CYW_NET_TLS_CONNECTIONS][HOLD_BYTES];

static int take_hold(int fd) {
    uint32_t used = 0;
    for (int i = 0; i < CYW_NET_SOCKETS; i++)
        if (net_fds[i].open && i != fd)
            used |= 1u << net_fds[i].hold;
    int k = 1;
    while (used >> k & 1)
        k++;
    net_fds[fd].hold = k;  // there is one: the chip has as many connections, and frees them later than we do
    return 0;
}

uint32_t net_tls_held(int fd) {
    return net_fds[fd].held;
}

int net_tls_collect(int fd, const net_status_t *s) {
    net_fd_t *f = &net_fds[fd];
    if (!f->open || !f->hold || (int32_t)(s->rx_ahead - s->rx_in) <= 0)
        return 0;
    uint32_t n = MIN(s->rx_ahead - f->rx_out, HOLD_BYTES - f->held);
    if (!n)
        return 0;
    uint32_t at = (f->held_at + f->held) % HOLD_BYTES, first = MIN(n, HOLD_BYTES - at);
    net_ring_read(fd, f->rx_out, holds[f->hold - 1] + at, first);
    net_ring_read(fd, f->rx_out + first, holds[f->hold - 1], n - first);
    f->rx_out += n;
    f->held += n;
    return net_tell(fd);
}

uint32_t net_tls_read(int fd, void *to, uint32_t n, bool peek) {
    net_fd_t *f = &net_fds[fd];
    n = MIN(n, f->held);
    uint32_t first = MIN(n, HOLD_BYTES - f->held_at);
    if (!n)
        return 0;
    memcpy(to, holds[f->hold - 1] + f->held_at, first);
    memcpy((uint8_t *)to + first, holds[f->hold - 1], n - first);
    if (!peek) {
        f->held_at = (f->held_at + n) % HOLD_BYTES;
        f->held -= n;
    }
    return n;
}

void net_tls_forget(int fd) {
    net_fds[fd].held = net_fds[fd].held_at = 0;
}
#endif

// ---- Handshake ----------------------------------------------------------------------------------

enum { ERRNO_MOST = 4095 };
static int least_version;  // cyw_tls_min_version(), 0 = what the chip does by itself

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
    if (net_outcome(e, r) < 0 || (least_version && net_tls_version(fd, least_version)))
        return -1;
    return take_hold(fd);
}

int net_tls_verify(int fd, cyw_tls_verify_t verify, void *arg) {
    int r = 0;
    if (!net_valid(fd))
        return net_fail(EBADF);
    if (net_outcome(cyw_net_chip_tls_verify(fd, verify != NULL, &r), r) < 0)
        return -1;
    net_fds[fd].verify = verify;
    net_fds[fd].verify_arg = arg;
    return 0;
}

int net_tls_version(int fd, int least) {
    int r = 0;
    if (!net_valid(fd))
        return net_fail(EBADF);
    return net_outcome(cyw_net_chip_tls_version(fd, least, &r), r) < 0 ? -1 : 0;
}

int cyw_tls_min_version(int version) {
    if (version != TLS_1_2_VERSION && version != TLS_1_3_VERSION)
        return net_fail(EINVAL);
    least_version = version;
    return 0;
}

int cyw_tls_on_verify(int fd, cyw_tls_verify_t verify, void *arg) {
    return net_tls_verify(fd, verify, arg);
}

static int decide(const net_question_t *q) {
    const net_fd_t *f = &net_fds[q->socket];
    int e = EPERM;  // the socket was closed meanwhile
    if (f->open && f->verify)
        e = f->verify(f->verify_arg, q->fault ? net_errno(q->fault) : 0, q->hash);
    if (e < 0 || e > ERRNO_MOST)
        e = EPERM;  // -1 is a refusal too
    return cyw_net_chip_tls_decide(q->number, e) ? net_fail(EIO) : 0;
}

static int give_root(net_question_t q) {
    uint8_t key[NET_KEY_BYTES] = {0};
    uint32_t bytes = 0;
    for (uint32_t i = 0; i < trusted_count && !bytes; i++)
        if (!memcmp(trusted[i].name, q.hash, sizeof q.hash) && !q.index--) {
            bytes = trusted[i].bytes;
            if (bytes > sizeof key)
                return net_fail(EMSGSIZE);
            memcpy(key, trusted[i].key, bytes);
        }
    return cyw_net_chip_tls_root(q.number, bytes, key) ? net_fail(EIO) : 0;
}

int net_tls_serve(void) {
    net_question_t q;
    if (cyw_net_chip_read_question(&q))
        return net_fail(EIO);
    if (q.number == answered)
        return 0;
    answered = q.number;
    return q.kind == NET_ASKS_ROOT ? give_root(q) : decide(&q);
}
