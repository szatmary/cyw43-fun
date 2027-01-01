// SPDX-License-Identifier: MIT
// The network of the access point: a second interface of lwIP next to the station's, and its DHCP and DNS servers.
#include <string.h>
#include "net.h"
#include "lwip/etharp.h"
#include "lwip/sys.h"
#include "lwip/timeouts.h"
#include "netif/ethernet.h"
#include "../ap/dhcp_server.h"
#include "../ap/dns_server.h"
#include "lwip_hooks.h"

enum { ROUND_MS = 50 };

static struct netif net_ap;
static struct udp_pcb *dhcp, *dns;
static dhcp_server_t server;
static dhcp_reply_t reply;
static const uint8_t *receiver;  // MAC for the packet that is sent now, NULL = ARP finds it

// ---- Interface ----------------------------------------------------------------------------------

static err_t ap_out(struct netif *n, struct pbuf *p, const ip4_addr_t *to) {
    if (receiver)
        return ethernet_output(n, p, (const struct eth_addr *)n->hwaddr, (const struct eth_addr *)receiver, ETHTYPE_IP);
    return etharp_output(n, p, to);
}

static bool usable(const struct netif *n) {
    return netif_is_up(n) && netif_is_link_up(n) && n->ip_addr.addr;
}

// lwIP asks first with the sender: replies go out where the question came in, also if both networks use the same
// addresses. Then without, for a packet to none of the networks: the station's is the way to the rest of the world.
struct netif *net_route(const ip4_addr_t *from, const ip4_addr_t *to) {
    struct netif *station = net_interfaces[0];
    if (!usable(&net_ap))
        return NULL;
    if (!from)
        return usable(station) ? NULL : &net_ap;
    if (from->addr == net_ap.ip_addr.addr)
        return &net_ap;
    return from->addr && from->addr == station->ip_addr.addr ? station : NULL;
}

// ---- Servers ------------------------------------------------------------------------------------

void dhcp_server_probe(uint32_t ip) {
    ip4_addr_t a = {lwip_htonl(ip)};
    etharp_request(&net_ap, &a);  // without memory for it there is no answer, like from an unused address
}

bool dhcp_server_taken(uint32_t ip, const uint8_t mac[6]) {
    ip4_addr_t a = {lwip_htonl(ip)};
    struct eth_addr *found;
    const ip4_addr_t *at;
    return etharp_find_addr(&net_ap, &a, &found, &at) >= 0 && memcmp(found, mac, 6);
}

static void send(struct udp_pcb *u, const void *data, uint32_t bytes, const ip_addr_t *to, uint16_t port) {
    struct pbuf *b = pbuf_alloc(PBUF_TRANSPORT, bytes, PBUF_RAM);
    if (!b)
        return;  // lost like on the air: the other side asks again
    memcpy(b->payload, data, bytes);
    udp_sendto_if(u, b, to, port, &net_ap);
    pbuf_free(b);
}

static void send_reply(void) {
    ip_addr_t to = {lwip_htonl(reply.ip)};
    receiver = reply.ip == ~0u ? NULL : reply.mac;
    send(dhcp, reply.data, sizeof reply.data, &to, DHCP_CLIENT_PORT);
    receiver = NULL;
}

static void on_dhcp(void *arg, struct udp_pcb *u, struct pbuf *b, const ip_addr_t *from, u16_t port) {
    const struct eth_hdr *frame = (const void *)((const uint8_t *)ip4_current_header() - SIZEOF_ETH_HDR);
    // b is in one piece, as every frame fits into a pbuf of the pool
    if (dhcp_server_input(&server, sys_now(), frame->src.addr, b->payload, b->len, &reply))
        send_reply();
    pbuf_free(b);
}

static void on_dns(void *arg, struct udp_pcb *u, struct pbuf *b, const ip_addr_t *from, u16_t port) {
    static uint8_t data[DNS_REPLY_MAX];
    uint32_t n = dns_server_answer(b->payload, b->len, server.ip, data);
    if (n)
        send(u, data, n, from, port);
    pbuf_free(b);
}

static void on_time(void *arg) {
    while (dhcp_server_round(&server, sys_now(), &reply))
        send_reply();
    sys_timeout(ROUND_MS, on_time, NULL);
}

static int serve(struct udp_pcb **u, uint16_t port, udp_recv_fn on_packet) {
    *u = udp_new();
    if (!*u)
        return NET_E_MEMORY;
    udp_bind_netif(*u, &net_ap);
    udp_recv(*u, on_packet, NULL);
    ip_set_option(*u, SOF_BROADCAST);
    return net_error(udp_bind(*u, IP_ANY_TYPE, port));
}

static void stop(struct udp_pcb **u) {
    if (*u)
        udp_remove(*u);
    *u = NULL;
}

// ---- Calls of the Pico --------------------------------------------------------------------------

CYW_CALL(void, ap_down) {
    net_interfaces[1] = NULL;
    sys_untimeout(on_time, NULL);
    stop(&dhcp);
    stop(&dns);
    if (!netif_is_up(&net_ap))
        return;
    netif_set_addr(&net_ap, IP4_ADDR_ANY4, IP4_ADDR_ANY4, IP4_ADDR_ANY4);  // ends its connections
    netif_set_link_down(&net_ap);
    netif_set_down(&net_ap);
}

// In network byte order. portal = it is gateway and DNS server too, and every name leads to it
CYW_CALL(int, ap_up, uint32_t ip, uint32_t mask, bool portal) {
    ap_down();
    if (!dhcp_server_start(&server, lwip_ntohl(ip), lwip_ntohl(mask), portal))
        return NET_E_ARGUMENT;
    if (!net_ap.input) {  // the first time. It stays in the list of lwIP
        netif_add(&net_ap, NULL, NULL, NULL, NULL, net_link_init, ethernet_input);
        net_ap.output = ap_out;
        net_ap.hwaddr_len = 6;
        memcpy(net_ap.hwaddr, net_interfaces[0]->hwaddr, 6);  // the firmware uses the same for both
    }
    int e = serve(&dhcp, DHCP_SERVER_PORT, on_dhcp);
    if (e == NET_OK && portal)
        e = serve(&dns, DNS_SERVER_PORT, on_dns);
    if (e != NET_OK) {
        ap_down();
        return e;
    }
    ip4_addr_t a = {ip}, m = {mask};
    netif_set_addr(&net_ap, &a, &m, IP4_ADDR_ANY4);
    netif_set_up(&net_ap);
    netif_set_link_up(&net_ap);
    on_time(NULL);
    net_interfaces[1] = &net_ap;
    return NET_OK;
}

// Address that the DHCP server has given to this MAC, 0 = none
CYW_CALL(uint32_t, ap_find, const uint8_t mac[8]) {
    return lwip_htonl(dhcp_server_find(&server, mac));
}
