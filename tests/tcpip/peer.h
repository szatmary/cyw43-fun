// Our TCP/IP alone with a hand-made other side, for states.c and fuzz.c: frames go in, and the answers are kept.
#pragma once
#include "frames.h"
#include "packets.h"

static uint32_t isn = 1000;       // what net_hash() says for a sequence number
static uint32_t random_state = 1;
static bool quiet, no_frames;     // quiet: nothing is kept
static uint32_t accept_limit = TIP_SOCKETS;
static uint8_t *frame;

uint32_t net_random(void) {
    random_state ^= random_state << 13;
    random_state ^= random_state >> 17;
    return random_state ^= random_state << 5;
}

static uint32_t extra_us;  // the clock in microseconds is so far ahead of the one in ms

uint32_t tip_us(void) {
    return tip.now * 1000 + extra_us;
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

static tip_socket_t *free_socket(void) {
    for (uint32_t i = 0; i < accept_limit; i++)
        if (tip.sockets[i].state == TIP_FREE)
            return &tip.sockets[i];
    return NULL;
}

uint32_t tip_wants(const tip_socket_t *listener) {
    (void)listener;
    uint32_t n = 0;
    for (uint32_t i = 0; i < accept_limit; i++)
        n += tip.sockets[i].state == TIP_FREE;
    return n;
}

tip_socket_t *tip_accepts(tip_socket_t *listener) {
    (void)listener;
    return free_socket();
}

bool tip_datagram(const tip_ends_t *e, const tip_in_t *in) {
    return tip_dhcp_in(e, in->data, in->bytes) || tip_dns_in(e, in->data, in->bytes) || tip_time_in(e, in->data, in->bytes) || e->port == 68;
}

static tip_lease_t leased;
static uint32_t leases;

void tip_leased(const tip_lease_t *lease) {
    leased = *lease;
    leases++;
    tip_address(0, lease->ip, lease->mask, lease->gateway);
}

static uint32_t unix_time, unix_ms, time_way, time_again = 3600000;

uint32_t tip_time_is(uint32_t seconds, uint32_t ms, uint32_t way_ms) {
    unix_time = seconds;
    unix_ms = ms;
    time_way = way_ms;
    return time_again;
}

static bool time_waited;

void tip_time_waits(bool on) {
    time_waited = on;
}

static void receive(const uint8_t *bytes, uint32_t n) {
    packet_in(bytes, n);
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

static void begin_test(void) {
    for (tip_socket_t *s = tip.sockets; s < tip.sockets + TIP_SOCKETS; s++)
        tip_forget(s);
    for (tip_half_t *p = tip.half; p < tip.half + TIP_HALF_OPEN; p++)
        tip_drop_request(p->request);
    MUST(!tip.held && !tip.out);
    uint32_t now = tip.now;
    tip_start(pool, TIP_BLOCKS);
    tip.now = now + 1000;
    memcpy(tip.nets[0].mac, our_mac, 6);
    tip_address(0, US, MASK, GATEWAY);
    accept_limit = TIP_SOCKETS;
    no_frames = quiet = false;
    isn = 1000;
    rounds();
    forget_sent();
}
