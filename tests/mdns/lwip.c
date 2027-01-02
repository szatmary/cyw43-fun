// lwIP under the responder
#include <stdio.h>
#include <string.h>
#include "lwip/dns.h"
#include "lwip/etharp.h"
#include "lwip/init.h"
#include "lwip/timeouts.h"
#include "netif/ethernet.h"
#include "net_mdns.h"
#include "chip/mdns_lwip.h"
#include "stack.h"

static struct netif nif;
static uint32_t now = 1000, seed = 1;

void net_assert(void) {
    fprintf(stderr, "a check of lwIP failed\n");  // the sanitizer shows where
    __builtin_trap();
}

uint32_t net_random(void) {
    return seed = seed * 1664525 + 1013904223;
}

uint32_t net_isn(uint32_t from, uint32_t from_port, uint32_t to, uint32_t to_port) {
    return from ^ from_port ^ to ^ to_port;
}

uint32_t sys_now(void) {
    return now;
}

sys_prot_t sys_arch_protect(void) {
    return 0;
}

void sys_arch_unprotect(sys_prot_t was) {
    (void)was;
}

static err_t out(struct netif *n, struct pbuf *p) {
    (void)n;
    uint8_t b[1600];
    frame_out(b, pbuf_copy_partial(p, b, sizeof b, 0));
    return ERR_OK;
}

static err_t start(struct netif *n) {
    n->hostname = "test";
    n->mtu = 1500;
    n->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP | NETIF_FLAG_ETHERNET | NETIF_FLAG_IGMP;
    n->output = etharp_output;
    n->linkoutput = out;
    memcpy(n->hwaddr, "\2\0\0\0\0\1", 6);
    n->hwaddr_len = 6;
    return ERR_OK;
}

static void tell_address(struct netif *n) {
    net_mdns_address(netif_ip4_addr(n)->addr, netif_ip4_netmask(n)->addr);
}

void stack_wait(uint32_t ms) {
    for (uint32_t end = now + ms; now != end;) {
        now++;
        sys_check_timeouts();
        net_mdns_round(now);
    }
}

void stack_frame(const uint8_t *frame, uint32_t bytes) {
    struct pbuf *p = pbuf_alloc(PBUF_RAW, bytes, PBUF_POOL);
    if (!p)
        return;
    pbuf_take(p, frame, bytes);
    if (nif.input(p, &nif) != ERR_OK)
        pbuf_free(p);
}

static void found(const char *name, const ip_addr_t *ip, void *arg) {
    (void)arg;
    printf("found %s %s\n", name, ip ? ipaddr_ntoa(ip) : "-");
}

void stack_resolve(const char *name) {
    ip_addr_t ip;
    dns_gethostbyname(name, &ip, found, NULL);
}

void stack_address(const char *text) {
    ip4_addr_t ip, mask, gateway;
    ip4addr_aton(text, &ip);
    IP4_ADDR(&mask, 255, 255, 255, 0);
    IP4_ADDR(&gateway, 10, 0, 0, 254);
    netif_set_addr(&nif, &ip, &mask, &gateway);
}

void stack_begin(void) {
    lwip_init();
    netif_add(&nif, NULL, NULL, NULL, NULL, start, ethernet_input);
    netif_set_default(&nif);
    netif_set_up(&nif);
    netif_set_link_up(&nif);
    mdns_lwip_begin(&nif);
    netif_set_status_callback(&nif, tell_address);
}
