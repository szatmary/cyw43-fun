#include "wifi.h"
#include <string.h>
#include "lwip/dhcp.h"
#include "lwip/etharp.h"
#include "lwip/init.h"
#include "lwip/timeouts.h"
#include "netif/ethernet.h"
#include "pico/stdlib.h"
#include "wpa.h"

enum { SNAP = 6 };
struct netif wifi_if;
static uint8_t me[6];

void join_link(bool up) {
    if (up) {
        netif_set_link_up(&wifi_if);
        dhcp_start(&wifi_if);
        return;
    }
    netif_set_link_down(&wifi_if);
    dhcp_stop(&wifi_if);
    netif_set_addr(&wifi_if, IP4_ADDR_ANY4, IP4_ADDR_ANY4, IP4_ADDR_ANY4);
}

void join_packet(const uint8_t *f, const uint8_t *p, uint32_t n) {
    struct pbuf *b = pbuf_alloc(PBUF_RAW, 12 + n - SNAP, PBUF_POOL);
    if (!b)
        return;
    pbuf_take_at(b, f + 4, 6, 0);   // to
    pbuf_take_at(b, f + 16, 6, 6);  // from
    pbuf_take_at(b, p + SNAP, n - SNAP, 12);
    if (wifi_if.input(b, &wifi_if))
        pbuf_free(b);
}

static err_t output(struct netif *n, struct pbuf *b) {
    static uint8_t content[SNAP + 1502] = {0xaa, 0xaa, 3};
    uint8_t to[6];
    if (!join_up() || b->tot_len < 14 || b->tot_len > 1514)
        return ERR_IF;
    pbuf_copy_partial(b, to, 6, 0);
    pbuf_copy_partial(b, content + SNAP, b->tot_len - 12, 12);  // from the type on
    return join_send(to, content, SNAP + b->tot_len - 12) ? ERR_OK : ERR_TIMEOUT;
}

static err_t begin(struct netif *n) {
    n->name[0] = 'w', n->name[1] = 'l', n->hostname = "pico";
    n->mtu = 1500, n->hwaddr_len = 6;
    memcpy(n->hwaddr, me, 6);
    n->output = etharp_output, n->linkoutput = output;
    n->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP | NETIF_FLAG_ETHERNET;
    return ERR_OK;
}

uint32_t sys_now(void) {
    return to_ms_since_boot(get_absolute_time());
}

void wifi_begin(void) {
    cyw_check(cyw_run(&wmac));
    join_begin(me);
    lwip_init();
    netif_add(&wifi_if, IP4_ADDR_ANY4, IP4_ADDR_ANY4, IP4_ADDR_ANY4, NULL, begin, ethernet_input);
    netif_set_default(&wifi_if), netif_set_up(&wifi_if);
}

void wifi_leave(void) {
    join_leave();
}

void wifi_join(const char *name, const char *password) {
    join_leave();
    wpa_password(name, password);
    join_network(name);
}

bool wifi_up(void) {
    return join_up() && !ip4_addr_isany(netif_ip4_addr(&wifi_if));
}

void wifi_poll(void) {
    join_poll();
    cyw_print_log();
    sys_check_timeouts();
}
