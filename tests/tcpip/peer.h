// Our TCP/IP alone with a hand-made other side, for states.c and fuzz.c: frames go in, and the answers are kept.
#pragma once
#include <string.h>
#include "invariants.h"

static void same(const char *what, int64_t got, int64_t want, int line) {
    if (got == want)
        return;
    printf("FAIL line %d: %s is %lld and not %lld\n", line, what, (long long)got, (long long)want);
    exit(1);
}
#define SAME(got, want) same(#got, (int64_t)(got), (int64_t)(want), __LINE__)

enum { US = 0x0100000a, THEM = 0x0200000a, MASK = 0x00ffffff, GATEWAY = 0xfe00000a, OUTSIDE = 0x01020304 };
enum { ROOM = 1920, BEFORE = 6, MOST_SENT = 4096 };
enum { F = 1, S = 2, R = 4, P = 8, A = 16 };

static const uint8_t our_mac[6] = {2, 0, 0, 0, 0, 1}, their_mac[6] = {2, 0, 0, 0, 0, 2};

typedef struct {
    uint32_t bytes, net;
    uint8_t data[1514];
} frame_t;
static frame_t sent[MOST_SENT];   // since forget_sent()
static uint32_t sents;
static uint32_t isn = 1000;       // what net_hash() says for a sequence number
static uint32_t random_state = 1;
static bool quiet, no_frames;     // quiet: nothing is kept
static uint32_t accept_limit = TIP_SOCKETS;
static uint32_t packets_out;      // allocated ones
static uint8_t *frame;

uint32_t net_random(void) {
    random_state ^= random_state << 13;
    random_state ^= random_state >> 17;
    return random_state ^= random_state << 5;
}

uint32_t net_hash(const uint32_t x[4]) {
    return x[3] ? (x[0] * 31 + x[1] * 17 + x[2] * 7 + x[3]) * 2654435761u : isn - tip.now * 250;
}

uint8_t *tip_frame_new(uint32_t bytes) {
    if (no_frames)
        return NULL;
    free(frame);
    sent[sents].bytes = bytes;
    MUST(bytes <= 1514);
    frame = malloc(BEFORE + bytes);
    return frame + BEFORE;
}

bool tip_frame_send(uint32_t net) {
    sent[sents].net = net;
    memcpy(sent[sents].data, frame + BEFORE, sent[sents].bytes);
    free(frame);
    frame = NULL;
    if (!quiet && sents < MOST_SENT - 1)
        sents++;
    return true;
}

void tip_packet_free(void *packet) {
    packets_out--;
    free(packet);
}

static tip_socket_t *free_socket(void) {
    for (uint32_t i = 0; i < accept_limit; i++)
        if (tip.sockets[i].state == TIP_FREE)
            return &tip.sockets[i];
    return NULL;
}

bool tip_wants(tip_socket_t *listener) {
    (void)listener;
    return free_socket();
}

tip_socket_t *tip_accepts(tip_socket_t *listener) {
    (void)listener;
    return free_socket();
}

bool tip_datagram(const tip_ends_t *e, const uint8_t *data, uint32_t bytes) {
    return tip_dhcp_in(e, data, bytes) || tip_dns_in(e, data, bytes) || tip_time_in(e, data, bytes) || e->port == 68;
}

static tip_lease_t leased;
static uint32_t leases;

void tip_leased(const tip_lease_t *lease) {
    leased = *lease;
    leases++;
    tip_address(0, lease->ip, lease->mask, lease->gateway);
}

static uint32_t unix_time;

void tip_time_is(uint32_t seconds) {
    unix_time = seconds;
}

static void receive(const uint8_t *bytes, uint32_t n) {
    uint8_t *p = malloc(BEFORE + ROOM);
    memcpy(p + BEFORE, bytes, n);
    packets_out++;
    if (!tip_input(0, p + BEFORE, n, ROOM - n, p))
        tip_packet_free(p);
    invariants();
    MUST(packets_out == tip.held);
}

static void pass(uint32_t ms) {  // the main loop runs every ms
    for (uint32_t i = 0; i < ms; i++) {
        tip.now++;
        tip_round();
        invariants();
    }
}

static void rounds(void) {
    tip_round();
    invariants();
}

typedef struct {
    uint32_t from, to;
    uint16_t from_port, to_port;
    uint32_t seq, ack, flags, window, bytes, urgent;
    const uint8_t *options;  // 4 bytes, or NULL
    const uint8_t *data;     // NULL = pattern by seq
} seg_t;

static uint8_t byte_at(uint32_t seq) {
    return seq * 7 + seq / 251;
}

static uint32_t make_ip(uint8_t *f, uint32_t from, uint32_t to, uint32_t protocol, uint32_t bytes) {
    ethernet_t *e = (ethernet_t *)f;
    memcpy(e->to, to == 0xffffffff ? (const uint8_t *)"\xff\xff\xff\xff\xff\xff" : our_mac, 6);
    memcpy(e->from, their_mac, 6);
    e->type = swap16(0x800);
    ip_t *h = (ip_t *)(e + 1);
    *h = (ip_t){0x45, 0, swap16(20 + bytes), 0, 0, 64, protocol, 0, from, to};
    h->sum = tip_sum_end(tip_sum(0, h, 20));
    return 34 + bytes;
}

static uint32_t make_tcp(uint8_t *f, const seg_t *g) {
    tcp_t *h = (tcp_t *)(f + 34);
    uint32_t options = g->options ? 4 : 0, n = 20 + options + g->bytes;
    *h = (tcp_t){swap16(g->from_port), swap16(g->to_port), swap32(g->seq), swap32(g->ack), (20 + options) * 4, g->flags,
                 swap16(g->window), 0, swap16(g->urgent)};
    uint8_t *d = (uint8_t *)(h + 1);
    if (options)
        memcpy(d, g->options, 4);
    for (uint32_t i = 0; i < g->bytes; i++)
        d[options + i] = g->data ? g->data[i] : byte_at(g->seq + i);
    tip_ends_t e = {.ip = g->to, .to_ip = g->from};
    h->sum = tip_sum_end(tip_sum(tip_sum_ends(&e, IP_TCP, n), h, n));
    return make_ip(f, g->from, g->to, IP_TCP, n);
}

static uint32_t datagram(uint8_t *f, const void *data, uint32_t from, uint32_t to,
                         uint16_t from_port, uint16_t port, uint32_t bytes) {
    uint8_t *h = f + 34;
    uint32_t n = 8 + bytes;
    const uint16_t ports[4] = {swap16(from_port), swap16(port), swap16(n), 0};
    memcpy(h, ports, 8);
    for (uint32_t i = 0; i < bytes; i++)
        h[8 + i] = data ? ((const uint8_t *)data)[i] : i;
    tip_ends_t e = {.ip = to, .to_ip = from};
    uint16_t sum = tip_sum_end(tip_sum(tip_sum_ends(&e, IP_UDP, n), h, n));
    memcpy(h + 6, &sum, 2);
    return make_ip(f, from, to, IP_UDP, n);
}

static void send_segment(seg_t g) {
    uint8_t f[1600];
    g.from = g.from ? g.from : THEM;
    g.to = g.to ? g.to : US;
    receive(f, make_tcp(f, &g));
}

static void send_arp_answer(uint32_t ip, const uint8_t *mac) {
    uint8_t f[42] = {0};
    memcpy(f, our_mac, 6);
    memcpy(f + 6, mac, 6);
    memcpy(f + 12, "\x08\x06\0\1\x08\0\6\4\0\2", 10);
    memcpy(f + 22, mac, 6);
    memcpy(f + 28, &ip, 4);
    memcpy(f + 32, our_mac, 6);
    memcpy(f + 38, &(uint32_t){US}, 4);
    receive(f, sizeof f);
}

// ---- What came back ------------------------------------------------------------------------------

typedef struct {
    uint32_t flags, seq, ack, window, bytes;
    uint16_t from_port, to_port;
    const uint8_t *data, *options;
} got_t;

static bool is_tcp(const frame_t *f) {
    return f->data[12] == 8 && !f->data[13] && f->data[23] == IP_TCP;
}

static uint32_t segments(void) {
    uint32_t n = 0;
    for (uint32_t k = 0; k < sents; k++)
        n += is_tcp(&sent[k]);
    return n;
}

// The segment number i since forget_sent(), -1 = the last one. flags 0 = there is none
static got_t segment(int i) {
    const frame_t *last = sent;
    if (i < 0)
        i += segments();
    if (i < 0 || (uint32_t)i >= segments())
        return (got_t){0};
    for (i++; (i -= is_tcp(last)); last++)
        ;
    const ip_t *p = (const ip_t *)(last->data + 14);
    const tcp_t *h = (const tcp_t *)(p + 1);
    uint32_t n = swap16(p->bytes) - 20, header = (h->length >> 4) * 4;
    tip_ends_t e = {.ip = p->from, .to_ip = p->to};
    MUST(last->bytes == n + 34 && !tip_sum_end(tip_sum(0, p, 20)));
    MUST(!tip_sum_end(tip_sum(tip_sum_ends(&e, IP_TCP, n), h, n)));
    return (got_t){h->flags, swap32(h->seq), swap32(h->ack), swap16(h->window), n - header, swap16(h->from), swap16(h->to),
                   (const uint8_t *)h + header, (const uint8_t *)(h + 1)};
}

static void forget_sent(void) {
    sents = 0;
}

static void begin_test(void) {
    for (tip_socket_t *s = tip.sockets; s < tip.sockets + TIP_SOCKETS; s++)
        tip_forget(s);
    MUST(!packets_out);
    uint32_t now = tip.now;
    tip_start();
    tip.now = now + 1000;
    memcpy(tip.nets[0].mac, our_mac, 6);
    tip_address(0, US, MASK, GATEWAY);
    accept_limit = TIP_SOCKETS;
    no_frames = quiet = false;
    isn = 1000;
    rounds();
    forget_sent();
}
