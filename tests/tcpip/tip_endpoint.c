// Our TCP/IP as an endpoint
#include <stdlib.h>
#include <string.h>
#include "endpoint.h"
#include "packets.h"

static host_t host;
static uint32_t random_state;
static uint8_t *frame;
static uint32_t frame_bytes;
static uint8_t parents[TIP_SOCKETS];  // listener + 1 of those that wait for accept()

uint32_t net_random(void) {
    return random_state = random_state * 1664525u + 1013904223u;
}

uint32_t net_hash(const uint32_t x[4]) {
    if (host.first_number && !x[3])  // not a cookie
        return host.first_number;
    uint32_t h = host.seed;
    for (int i = 0; i < 4; i++)
        h = (h ^ x[i]) * 16777619u + (h >> 13);
    return h ^ h >> 16;
}

uint8_t *tip_frame_new(uint32_t bytes) {
    free(frame);
    frame_bytes = bytes;
    frame = malloc(BEFORE + bytes);
    return frame + BEFORE;
}

bool tip_frame_send(uint32_t net) {
    (void)net;
    host.out(frame + BEFORE, frame_bytes);
    free(frame);
    frame = NULL;
    return true;
}

static int find_free(void) {
    for (int i = 0; i < TIP_SOCKETS; i++)
        if (tip.sockets[i].state == TIP_FREE)
            return i;
    return -1;
}

uint32_t tip_wants(const tip_socket_t *listener) {
    (void)listener;
    uint32_t n = 0;
    for (int i = 0; i < TIP_SOCKETS; i++)
        n += tip.sockets[i].state == TIP_FREE;
    return n;
}

tip_socket_t *tip_accepts(tip_socket_t *listener) {
    int i = find_free();
    if (i < 0)
        return NULL;
    parents[i] = listener - tip.sockets + 1;
    return &tip.sockets[i];
}

bool tip_datagram(const tip_ends_t *e, const uint8_t *data, uint32_t bytes) {
    return tip_dhcp_in(e, data, bytes);
}

void tip_leased(const tip_lease_t *l) {
    tip_address(0, l->ip, l->mask, l->gateway);
}

void tip_time_is(uint32_t seconds) {
    (void)seconds;
}

static void start(const host_t *h) {
    host = *h;
    random_state = h->seed;
    tip_start();
    memcpy(tip.nets[0].mac, h->mac, 6);
    tip_address(0, h->ip, h->mask, h->gateway);
}

static void input(const uint8_t *from, uint32_t bytes, uint32_t now) {
    tip.now = now;
    packet_in(from, bytes);
}

static void rounds(uint32_t now) {
    tip.now = now;
    tip_round();
    tip_dhcp_round();
    invariants();
}

static int listens(uint16_t port) {
    int i = find_free();
    if (i < 0 || !tip_reserve(&tip.sockets[i], 0, port, false, false))
        return -1;
    tip_listen(&tip.sockets[i]);
    return i;
}

static int accepts(int listener) {
    for (int i = 0; i < TIP_SOCKETS; i++)
        if (parents[i] == listener + 1) {
            parents[i] = 0;
            return i;
        }
    return -1;
}

static int connects(uint32_t ip, uint16_t from_port, uint16_t port) {
    int i = find_free();
    if (i < 0)
        return -1;
    tip_socket_t *s = &tip.sockets[i];
    return !tip_reserve(s, 0, from_port, false, true) || !tip_connect(s, ip, port) ? -1 : i;
}

static uint32_t sends(int i, const uint8_t *data, uint32_t bytes) {
    tip_socket_t *s = &tip.sockets[i];
    uint32_t done = 0, n;
    if (s->state < TIP_CONNECTS || s->state > TIP_OPEN)
        return 0;
    for (uint8_t *to; n = bytes - done, done < bytes && (to = tip_space(s, &n)); done += n) {
        n = least(n, bytes - done);
        memcpy(to, data + done, n);
        tip_written(s, n);
    }
    return done;
}

static uint32_t recvs(int i, uint8_t *data, uint32_t bytes) {
    tip_socket_t *s = &tip.sockets[i];
    uint32_t done = 0;
    while (done < bytes && s->rx) {
        uint32_t n = least(s->rx->bytes, bytes - done);
        memcpy(data + done, tip_piece_data(s->rx), n);
        tip_read(s, n);
        done += n;
    }
    return done;
}

static bool has_ended(int i) {
    return tip.sockets[i].ended && !tip.sockets[i].rx;
}

static void ends(int i) {
    tip_end(&tip.sockets[i]);
}

static void closes(int i) {
    tip_close(&tip.sockets[i]);
}

static condition_t condition(int i) {
    const tip_socket_t *s = &tip.sockets[i];
    return s->state == TIP_FREE ? FREE : s->state == TIP_OPEN ? CONNECTED : s->state == TIP_OVER ? (s->error ? FAILED : CONNECTED) : CONNECTING;
}

static int in_use(void) {
    int n = tip.held;
    for (int i = 0; i < TIP_SOCKETS; i++)
        n += (tip.sockets[i].state != TIP_FREE) + tip.sockets[i].sending;
    return n;
}

static void counts(uint32_t *timeouts, uint32_t *fast) {
    *timeouts = tip.timeouts;
    *fast = tip.fast;
}

static void ask_address(void) {
    tip_dhcp_start("pico");
}

static uint32_t address(void) {
    return tip.nets[0].ip;
}

const endpoint_t endpoint = {start, input, rounds, listens, accepts, connects, sends, recvs, has_ended, ends, closes,
                             condition, in_use, counts, ask_address, address};
