// lwIP as an endpoint. It has rings for each socket and uses lwIP as firmware/lwip/net.c does
#include <stdlib.h>
#include <string.h>
#include "endpoint.h"
#include "lwip/dhcp.h"
#include "lwip/etharp.h"
#include "lwip/init.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/timeouts.h"
#include "netif/ethernet.h"

enum { SOCKETS = MEMP_NUM_TCP_PCB, RX = TCP_WND > 8192 ? 65536 : 8192, TX = TCP_SND_BUF > 4096 ? 65536 : 4096 };

static struct {
    struct tcp_pcb *tcp;
    bool used, listens, connected, failed, over, end_received, end_wanted, end_sent, closed;
    int parent;
    uint32_t rx_in, rx_out, tx_in, tx_given, tx_out;
    uint8_t rx[RX], tx[TX];
} sockets[SOCKETS];
static host_t host;
static struct netif nif;
static uint32_t now, random_state;

void net_assert(void) {
    abort();
}

uint32_t net_random(void) {
    return random_state = random_state * 1664525u + 1013904223u;
}

uint32_t net_isn(uint32_t from, uint32_t from_port, uint32_t to, uint32_t to_port) {
    return host.first_number ? host.first_number : net_random() ^ from ^ from_port ^ to ^ to_port;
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

static err_t link_out(struct netif *n, struct pbuf *p) {
    (void)n;
    uint8_t *b = malloc(p->tot_len);
    pbuf_copy_partial(p, b, p->tot_len, 0);
    host.out(b, p->tot_len);
    free(b);
    return ERR_OK;
}

static err_t link_init(struct netif *n) {
    n->mtu = 1500;
    n->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP | NETIF_FLAG_ETHERNET;
    n->output = etharp_output;
    n->linkoutput = link_out;
    memcpy(n->hwaddr, host.mac, 6);
    n->hwaddr_len = 6;
    return ERR_OK;
}

static void start(const host_t *h) {
    host = *h;
    random_state = h->seed;
    lwip_init();
    ip4_addr_t ip = {h->ip}, mask = {h->mask}, gateway = {h->gateway};
    netif_add(&nif, &ip, &mask, &gateway, NULL, link_init, ethernet_input);
    netif_set_default(&nif);
    netif_set_up(&nif);
    netif_set_link_up(&nif);
}

static void input(const uint8_t *frame, uint32_t bytes, uint32_t ms) {
    now = ms;
    struct pbuf *p = pbuf_alloc(PBUF_RAW, bytes, PBUF_POOL);
    if (!p)
        return;
    pbuf_take(p, frame, bytes);
    if (nif.input(p, &nif) != ERR_OK)
        pbuf_free(p);
}

static err_t on_recv(void *arg, struct tcp_pcb *p, struct pbuf *b, err_t e) {
    (void)p, (void)e;
    int i = (int)(intptr_t)arg;
    if (!b) {
        sockets[i].end_received = true;
        return ERR_OK;
    }
    for (struct pbuf *q = b; q; q = q->next)
        for (int k = 0; k < q->len; k++)
            sockets[i].rx[sockets[i].rx_in++ % RX] = ((uint8_t *)q->payload)[k];
    pbuf_free(b);
    return ERR_OK;
}

static err_t on_sent(void *arg, struct tcp_pcb *p, u16_t bytes) {
    (void)p;
    sockets[(intptr_t)arg].tx_out += bytes;
    return ERR_OK;
}

static void on_error(void *arg, err_t e) {
    int i = (int)(intptr_t)arg;
    sockets[i].tcp = NULL;
    sockets[i].over = true;
    sockets[i].failed = e != ERR_CLSD;
    if (sockets[i].closed)
        sockets[i].used = false;
}

static err_t on_connect(void *arg, struct tcp_pcb *p, err_t e) {
    (void)p, (void)e;
    sockets[(intptr_t)arg].connected = true;
    return ERR_OK;
}

static void use(int i, struct tcp_pcb *p) {
    sockets[i].tcp = p;
    tcp_arg(p, (void *)(intptr_t)i);
    tcp_recv(p, on_recv);
    tcp_sent(p, on_sent);
    tcp_err(p, on_error);
}

static int take(void) {
    for (int i = 0; i < SOCKETS; i++)
        if (!sockets[i].used) {
            memset(&sockets[i], 0, offsetof(__typeof__(sockets[0]), rx));
            sockets[i].used = true;
            sockets[i].parent = -1;
            return i;
        }
    return -1;
}

static err_t on_accept(void *arg, struct tcp_pcb *p, err_t e) {
    int i = e == ERR_OK ? take() : -1;
    if (i < 0)
        return ERR_MEM;
    use(i, p);
    sockets[i].connected = true;
    sockets[i].parent = (int)(intptr_t)arg;
    return ERR_OK;
}

static void forget(struct tcp_pcb *p) {
    tcp_arg(p, NULL);
    tcp_recv(p, NULL);
    tcp_sent(p, NULL);
    tcp_err(p, NULL);
}

static void step(int i) {
    struct tcp_pcb *p = sockets[i].tcp;
    if (!sockets[i].used || !p || sockets[i].listens || !sockets[i].connected)
        return;
    uint32_t room = LWIP_MIN(RX - (sockets[i].rx_in - sockets[i].rx_out), TCP_WND), left;
    if (room > p->rcv_wnd)
        tcp_recved(p, room - p->rcv_wnd);
    while ((left = sockets[i].tx_in - sockets[i].tx_given)) {
        uint32_t at = sockets[i].tx_given % TX, n = LWIP_MIN(LWIP_MIN(left, TX - at), LWIP_MIN(tcp_sndbuf(p), 65535));
        if (!n || tcp_write(p, sockets[i].tx + at, n, n < left ? TCP_WRITE_FLAG_MORE : 0) != ERR_OK)
            break;
        sockets[i].tx_given += n;
    }
    tcp_output(p);
    if (!left && sockets[i].end_wanted && !sockets[i].end_sent)
        sockets[i].end_sent = tcp_shutdown(p, 0, 1) == ERR_OK;
    bool done = sockets[i].tx_out == sockets[i].tx_in && sockets[i].end_sent;
    if (done && (sockets[i].end_received || sockets[i].closed)) {
        forget(p);
        if (!sockets[i].end_received)
            tcp_close(p);
        sockets[i].tcp = NULL;
        sockets[i].over = true;
        if (sockets[i].closed)
            sockets[i].used = false;
    }
}

static void rounds(uint32_t ms) {
    now = ms;
    sys_check_timeouts();
    for (int i = 0; i < SOCKETS; i++)
        step(i);
}

static int listens(uint16_t port) {
    int i = take();
    struct tcp_pcb *p = tcp_new();
    tcp_bind(p, IP_ADDR_ANY, port);
    p = tcp_listen(p);
    sockets[i].tcp = p;
    sockets[i].listens = true;
    tcp_arg(p, (void *)(intptr_t)i);
    tcp_accept(p, on_accept);
    return i;
}

static int accepts(int listener) {
    for (int i = 0; i < SOCKETS; i++)
        if (sockets[i].used && sockets[i].parent == listener) {
            sockets[i].parent = -1;
            return i;
        }
    return -1;
}

static int connects(uint32_t ip, uint16_t from_port, uint16_t port) {
    int i = take();
    struct tcp_pcb *p = i < 0 ? NULL : tcp_new();
    if (!p)
        return -1;
    use(i, p);
    ip_set_option(p, SOF_REUSEADDR);
    ip_addr_t a = {ip};
    if (tcp_bind(p, IP_ADDR_ANY, from_port) == ERR_OK && tcp_connect(p, &a, port, on_connect) == ERR_OK)
        return i;
    tcp_abort(p);
    sockets[i].used = false;
    return -1;
}

static uint32_t sends(int i, const uint8_t *data, uint32_t bytes) {
    uint32_t n = LWIP_MIN(bytes, TX - (sockets[i].tx_in - sockets[i].tx_out));
    if (!sockets[i].tcp)
        return 0;
    for (uint32_t k = 0; k < n; k++)
        sockets[i].tx[sockets[i].tx_in++ % TX] = data[k];
    return n;
}

static uint32_t recvs(int i, uint8_t *data, uint32_t bytes) {
    uint32_t n = LWIP_MIN(bytes, sockets[i].rx_in - sockets[i].rx_out);
    for (uint32_t k = 0; k < n; k++)
        data[k] = sockets[i].rx[sockets[i].rx_out++ % RX];
    return n;
}

static bool has_ended(int i) {
    return sockets[i].end_received && sockets[i].rx_in == sockets[i].rx_out;
}

static void ends(int i) {
    sockets[i].end_wanted = true;
}

static void closes(int i) {
    struct tcp_pcb *p = sockets[i].tcp;
    if (p && !sockets[i].listens && sockets[i].connected && sockets[i].rx_in == sockets[i].rx_out) {
        sockets[i].closed = sockets[i].end_wanted = true;
        return;
    }
    if (p && sockets[i].listens)
        tcp_close(p);
    else if (p) {
        forget(p);
        tcp_abort(p);
    }
    sockets[i].used = false;
}

static condition_t condition(int i) {
    return !sockets[i].used ? FREE : sockets[i].failed ? FAILED : sockets[i].connected ? CONNECTED : CONNECTING;
}

static int in_use(void) {
    int n = 0;
    for (int i = 0; i < SOCKETS; i++)
        n += sockets[i].used;
    return n;
}

static void counts(uint32_t *timeouts, uint32_t *fast) {
    *timeouts = *fast = 0;
}

static void ask_address(void) {
#if LWIP_DHCP
    dhcp_start(&nif);
#endif
}

static uint32_t address(void) {
    return ip4_addr_get_u32(netif_ip4_addr(&nif));
}

const endpoint_t endpoint = {start, input, rounds, listens, accepts, connects, sends, recvs, has_ended, ends, closes,
                             condition, in_use, counts, ask_address, address};
