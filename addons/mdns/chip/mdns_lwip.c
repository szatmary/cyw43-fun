// SPDX-License-Identifier: MIT
// Multicast DNS on lwIP: what ../net_mdns.h needs from the TCP/IP.
#include "mdns_lwip.h"
#include "lwip/igmp.h"
#include "lwip/udp.h"
#include "../net_mdns.h"

static struct netif *nif;
static struct udp_pcb *pcb;

void mdns_send(const uint8_t *data, uint32_t bytes, uint32_t to, uint32_t port) {
    struct pbuf *b = pbuf_alloc(PBUF_TRANSPORT, bytes, PBUF_RAM);
    if (!b)
        return;  // lwIP's memory is full. Like a packet that got lost
    pbuf_take(b, data, bytes);
    udp_sendto_if(pcb, b, &(ip_addr_t)IPADDR4_INIT(to), port, nif);
    pbuf_free(b);
}

static void on_packet(void *arg, struct udp_pcb *u, struct pbuf *b, const ip_addr_t *from, u16_t port) {
    if (!b->next)  // a frame never needs two buffers
        net_mdns_in(from->addr, port, b->payload, b->len);
    pbuf_free(b);
}

void mdns_lwip_begin(struct netif *netif) {
    static const ip_addr_t group = IPADDR4_INIT_BYTES(224, 0, 0, 251);
    nif = netif;
    pcb = udp_new();
    err_t e = udp_bind(pcb, IP4_ADDR_ANY, MDNS_PORT);  // right after lwip_init(), so there is one, and the port is free
    LWIP_ASSERT("port for multicast DNS", e == ERR_OK);
    pcb->ttl = MDNS_HOP_LIMIT;
    udp_bind_netif(pcb, netif);
    udp_recv(pcb, on_packet, NULL);
    e = igmp_joingroup_netif(netif, &group);
    LWIP_ASSERT("group for multicast DNS", e == ERR_OK);
}
