// SPDX-License-Identifier: MIT
// The network of the access point without lwIP. It is the only network then, as the board cannot join another one meanwhile.
#include "ap_tight.h"
#include <string.h>
#include "../../../firmware/sockets/loop.h"
#include "../dhcp_server.h"
#include "../dns_server.h"

static dhcp_server_t server;
static dhcp_reply_t reply;
static bool open;

// ---- Servers ------------------------------------------------------------------------------------

void dhcp_server_probe(uint32_t ip) {
    const uint8_t *mac;
    tip_mac(0, swap32(ip), &mac);  // asks, if it does not know it
}

bool dhcp_server_taken(uint32_t ip, const uint8_t mac[6]) {
    const uint8_t *found;
    return tip_mac(0, swap32(ip), &found) == TIP_SENT && memcmp(found, mac, 6);
}

static void send(const tip_ends_t *e, const uint8_t mac[6], const void *data, uint32_t bytes) {
    uint8_t *to = tip_datagram_to(mac, bytes);
    if (!to)
        return;  // lost like on the air: the other side asks again
    memcpy(to, data, bytes);
    tip_datagram_go(e, bytes, 64);
}

static void send_reply(void) {
    static const uint8_t everybody[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    tip_ends_t e = {.ip = tip.nets[0].ip, .to_ip = swap32(reply.ip), .port = DHCP_SERVER_PORT, .to_port = DHCP_CLIENT_PORT};
    send(&e, reply.ip == ~0u ? everybody : reply.mac, reply.data, sizeof reply.data);
}

bool ap_net_in(const tip_ends_t *e, const tip_in_t *in) {
    const uint8_t *from = in->frame + 6;
    if (!open || (e->port != DHCP_SERVER_PORT && (e->port != DNS_SERVER_PORT || !server.gateway)))
        return false;
    if (e->port == DHCP_SERVER_PORT) {
        if (dhcp_server_input(&server, tip.now, from, in->data, in->bytes, &reply))
            send_reply();
        return true;
    }
    static uint8_t data[DNS_REPLY_MAX];
    uint32_t n = dns_server_answer(in->data, in->bytes, server.ip, data);
    if (n)
        send(e, from, data, n);
    return true;
}

void ap_net_round(void) {
    while (open && dhcp_server_round(&server, tip.now, &reply))
        send_reply();
}

// ---- Calls of the Pico, as in ap.c ---------------------------------------------------------------

CYW_CALL(void, ap_down) {
    if (open)
        net_serve(0, 0);  // ends its connections
    open = false;
}

CYW_CALL(int, ap_up, uint32_t ip, uint32_t mask, bool portal) {
    ap_down();
    if (!dhcp_server_start(&server, swap32(ip), swap32(mask), portal))
        return NET_E_ARGUMENT;
    net_serve(ip, mask);
    open = true;
    return NET_OK;
}

CYW_CALL(uint32_t, ap_find, const uint8_t mac[8]) {
    return swap32(dhcp_server_find(&server, mac));
}
