// Our TCP/IP alone with a hand-made other side, for states.c and fuzz.c: frames go in, and the answers are kept.
#pragma once
#include "frames.h"

enum { ROOM = 1920, BEFORE = 6 };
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
