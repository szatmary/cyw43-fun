// Our own TCP/IP under the responder
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include "chip/mdns_tight.h"
#include "net_mdns.h"
#include "stack.h"
#include "../tcpip/packets.h"

static uint32_t seed = 1;
static uint8_t out[BEFORE + 1600];
static uint32_t out_bytes;
static char asked[TIP_ASKERS][128];  // the names that are asked for, "" = none

uint32_t net_random(void) {
    return seed = seed * 1664525 + 1013904223;
}

uint32_t net_hash(const uint32_t x[4]) {
    return x[0] ^ x[1] ^ x[2] ^ x[3];
}

uint32_t tip_us(void) {
    return tip.now * 1000;
}

uint8_t *tip_frame_new(uint32_t bytes) {
    out_bytes = bytes;
    return out + BEFORE;
}

bool tip_frame_send(uint32_t net) {
    (void)net;
    frame_out(out + BEFORE, out_bytes);
    return true;
}

uint32_t tip_wants(const tip_socket_t *listener) {
    (void)listener;
    return 0;
}

tip_socket_t *tip_accepts(tip_socket_t *listener) {
    (void)listener;
    return NULL;
}

bool tip_datagram(const tip_ends_t *e, const tip_in_t *in) {
    return mdns_net_in(e, in) || tip_dns_in(e, in->data, in->bytes);
}

void link_calm(bool on) {
    (void)on;
}

void tip_leased(const tip_lease_t *lease) {
    (void)lease;
}

void stack_begin(void) {
    tip.now = 1000;
    tip_start();
    memcpy(tip.nets[0].mac, "\2\0\0\0\0\1", 6);
}

void stack_address(const char *ip) {
    tip_address(0, inet_addr(ip), inet_addr("255.255.255.0"), inet_addr("10.0.0.254"));
    net_mdns_address(tip.nets[0].ip, tip.nets[0].mask);
}

static void tell_names(void) {
    for (uint32_t who = 0; who < TIP_ASKERS; who++) {
        uint32_t ip;
        tip_name_t state = tip_dns_answer(who, &ip);
        if (*asked[who] && state != TIP_NAME_WAITS) {
            printf("found %s %s\n", asked[who], state == TIP_NAME_FOUND ? inet_ntoa((struct in_addr){ip}) : "-");
            *asked[who] = 0;
        }
    }
}

void stack_wait(uint32_t ms) {
    for (uint32_t end = tip.now + ms; tip.now != end;) {
        tip.now++;
        tip_dns_round();
        net_mdns_round(tip.now);
        tip_round();
        tell_names();
    }
}

void stack_frame(const uint8_t *frame, uint32_t bytes) {
    packet_in(frame, bytes);
    tell_names();
}

void stack_resolve(const char *name) {
    uint32_t who = 0;
    while (who < TIP_ASKERS - 1 && *asked[who])
        who++;
    snprintf(asked[who], sizeof asked[who], "%s", name);
    tip_dns_ask(who, name);
}
