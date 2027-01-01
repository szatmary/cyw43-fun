// Multicast DNS of addons/mdns with lwIP on a PC. mdns_native.py sends commands to stdin; time stands still between
// them. Every frame that goes out is a line "frame <hex>", and every command ends with "ok <result>".
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "lwip/dns.h"
#include "lwip/etharp.h"
#include "lwip/init.h"
#include "lwip/timeouts.h"
#include "netif/ethernet.h"
#include "net_mdns.h"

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
    uint16_t bytes = pbuf_copy_partial(p, b, sizeof b, 0);
    printf("frame ");
    for (int i = 0; i < bytes; i++)
        printf("%02x", b[i]);
    printf("\n");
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
    net_mdns_address(netif_ip4_addr(n)->addr);
}

static void wait_ms(uint32_t ms) {
    for (uint32_t end = now + ms; now != end;) {
        now++;
        sys_check_timeouts();
    }
}

static void frame_in(const char *hex) {
    uint32_t bytes = strlen(hex) / 2;
    struct pbuf *p = pbuf_alloc(PBUF_RAW, bytes, PBUF_POOL);
    if (!p)
        return;
    for (uint32_t i = 0; i < bytes; i++) {
        unsigned v;
        sscanf(hex + 2 * i, "%2x", &v);
        ((uint8_t *)p->payload)[i] = v;
    }
    if (nif.input(p, &nif) != ERR_OK)
        pbuf_free(p);
}

static void found(const char *name, const ip_addr_t *ip, void *arg) {
    (void)arg;
    printf("found %s %s\n", name, ip ? ipaddr_ntoa(ip) : "-");
}

static char line[8192], *at;
static char *word(void) {  // up to a tab
    char *w = at, *end = w + strcspn(w, "\t");
    at = *end ? end + 1 : end;
    *end = 0;
    return w;
}

static void texts(mdns_txt_t *t) {
    while (*at)
        if (!mdns_txt_put(t, word()))
            printf("too long\n");
}

int main(void) {
    lwip_init();
    netif_add(&nif, NULL, NULL, NULL, NULL, start, ethernet_input);
    netif_set_default(&nif);
    netif_set_up(&nif);
    netif_set_link_up(&nif);
    net_mdns_begin(&nif);
    netif_set_status_callback(&nif, tell_address);
    while (fgets(line, sizeof line, stdin)) {
        line[strcspn(line, "\n")] = 0;
        at = line;
        char *c = word();
        int r = 0;
        if (!strcmp(c, "address")) {
            ip4_addr_t ip, mask, gateway;
            ip4addr_aton(word(), &ip);
            IP4_ADDR(&mask, 255, 255, 255, 0);
            IP4_ADDR(&gateway, 10, 0, 0, 254);
            netif_set_addr(&nif, &ip, &mask, &gateway);
        } else if (!strcmp(c, "wait"))
            wait_ms(atoi(word()));
        else if (!strcmp(c, "frame"))
            frame_in(word());
        else if (!strcmp(c, "host"))
            r = net_mdns_host(word());
        else if (!strcmp(c, "add")) {
            mdns_service_t s = {0};
            strncpy(s.name, word(), sizeof s.name);
            strncpy(s.type, word(), sizeof s.type);
            s.port = atoi(word());
            texts(&s.txt);
            r = net_mdns_add(&s);
        } else if (!strcmp(c, "raw")) {  // a TXT record that is malformed
            mdns_txt_t t = {.bytes = atoi(word())};
            t.data[0] = atoi(word());
            r = net_mdns_txt(0, &t);
        } else if (!strcmp(c, "txt")) {
            mdns_txt_t t = {0};
            int slot = atoi(word());
            texts(&t);
            r = net_mdns_txt(slot, &t);
        } else if (!strcmp(c, "remove"))
            net_mdns_remove(atoi(word()));
        else if (!strcmp(c, "goodbye"))
            net_mdns_goodbye();
        else if (!strcmp(c, "name"))
            printf("name %s\n", net_mdns_ready() ? net_mdns_name() : "");
        else if (!strcmp(c, "resolve")) {
            ip_addr_t ip;
            r = dns_gethostbyname(word(), &ip, found, NULL);
        }
        printf("ok %d\n", r);
        fflush(stdout);
    }
}
