// The TCP of "the PC" in the network of virtual boards: lwIP, for network.py, which connects each connection here to a socket of
// the real PC. Packets are whole IP packets. What happens is told by event(), and nobody may call anything here from there.
#include <stdbool.h>
#include <stdlib.h>
#include "lwip/init.h"
#include "lwip/ip.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/timeouts.h"

typedef enum { ACCEPTED, CONNECTED, DATA, SENT, ENDED, FAILED } event_t;
enum { MOST = 1000, CONNECT_MS = 75000 };
typedef struct {
    struct tcp_pcb *pcb;
    bool used, ended, ends;  // the last two: the board has sent its end, and so have we
    uint32_t began;          // connect(), ms
} connection_t;

static connection_t connections[MOST];
static struct netif nif;
static void (*out)(const uint8_t *packet, uint32_t bytes);
static void (*event)(int event, int connection, const uint8_t *data, uint32_t n);
static uint32_t now, random_state;

void net_assert(void) {
    abort();
}

uint32_t net_random(void) {
    return random_state = random_state * 1664525u + 1013904223u;
}

uint32_t net_isn(uint32_t from, uint32_t from_port, uint32_t to, uint32_t to_port) {
    return net_random() ^ from ^ from_port << 16 ^ to ^ to_port;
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

static err_t packet_out(struct netif *n, struct pbuf *p, const ip4_addr_t *to) {
    (void)n, (void)to;
    static uint8_t b[1500];
    LWIP_ASSERT("longer than the MTU", p->tot_len <= sizeof b);
    out(b, pbuf_copy_partial(p, b, p->tot_len, 0));
    return ERR_OK;
}

static err_t begin(struct netif *n) {
    n->mtu = 1500;
    n->output = packet_out;
    return ERR_OK;
}

void gateway_start(uint32_t ip, uint32_t mask, uint32_t seed, void (*o)(const uint8_t *, uint32_t),
                   void (*e)(int, int, const uint8_t *, uint32_t)) {
    out = o, event = e, random_state = seed;
    lwip_init();
    ip4_addr_t address = {ip}, m = {mask};
    netif_add(&nif, &address, &m, NULL, NULL, begin, ip_input);
    netif_set_default(&nif);
    netif_set_up(&nif);
    netif_set_link_up(&nif);
}

void gateway_input(const uint8_t *packet, uint32_t bytes, uint32_t ms) {
    now = ms;
    struct pbuf *p = pbuf_alloc(PBUF_RAW, bytes, PBUF_RAM);
    LWIP_ASSERT("memory", p);
    pbuf_take(p, packet, bytes);
    if (nif.input(p, &nif) != ERR_OK)
        pbuf_free(p);
}

void gateway_round(uint32_t ms) {
    now = ms;
    for (connection_t *c = connections; c < connections + MOST; c++)
        if (c->used && c->pcb->state == SYN_SENT && now - c->began < CONNECT_MS)
            c->pcb->nrtx = 0;  // lwIP gives up after 12 s at most, a Mac after 75 s
    sys_check_timeouts();
}

// The board begins again with the ports of a connection that is over. A Mac lets it, lwIP would answer with RST
void gateway_begins(uint32_t ip, uint16_t from_port, uint16_t port) {
    for (struct tcp_pcb *p = tcp_tw_pcbs; p; p = p->next)
        if (p->remote_ip.addr == ip && p->remote_port == from_port && p->local_port == port) {
            tcp_abort(p);
            return;
        }
}

// ---- connections ---------------------------------------------------------------------------------

static void forget(int i) {
    struct tcp_pcb *p = connections[i].pcb;
    tcp_arg(p, NULL), tcp_recv(p, NULL), tcp_sent(p, NULL), tcp_err(p, NULL);
    connections[i] = (connection_t){0};
}

static void both_ended(int i) {  // lwIP does the rest alone
    if (connections[i].ended && connections[i].ends)
        forget(i);
}

static err_t on_recv(void *arg, struct tcp_pcb *p, struct pbuf *b, err_t e) {
    (void)p, (void)e;
    int i = (int)(intptr_t)arg;
    if (!b) {
        event(ENDED, i, NULL, 0);
        connections[i].ended = true;
        both_ended(i);
        return ERR_OK;
    }
    for (struct pbuf *q = b; q; q = q->next)
        event(DATA, i, q->payload, q->len);
    pbuf_free(b);
    return ERR_OK;
}

static err_t on_sent(void *arg, struct tcp_pcb *p, u16_t bytes) {
    (void)p;
    event(SENT, (int)(intptr_t)arg, NULL, bytes);
    return ERR_OK;
}

static void on_error(void *arg, err_t e) {
    int i = (int)(intptr_t)arg;
    connections[i] = (connection_t){0};
    event(FAILED, i, NULL, e == ERR_RST);
}

static err_t on_connect(void *arg, struct tcp_pcb *p, err_t e) {
    (void)p, (void)e;
    event(CONNECTED, (int)(intptr_t)arg, NULL, 0);
    return ERR_OK;
}

static int use(struct tcp_pcb *p) {
    for (int i = 0; i < MOST; i++)
        if (!connections[i].used) {
            connections[i] = (connection_t){p, true, false, false, now};
            tcp_arg(p, (void *)(intptr_t)i), tcp_recv(p, on_recv), tcp_sent(p, on_sent), tcp_err(p, on_error);
            tcp_nagle_disable(p);  // the socket of the PC has decided that already
            return i;
        }
    return -1;
}

static err_t on_accept(void *arg, struct tcp_pcb *p, err_t e) {
    (void)arg;
    int i = e == ERR_OK ? use(p) : -1;
    if (i < 0)
        return ERR_MEM;
    uint32_t from[3] = {p->remote_ip.addr, p->remote_port, p->local_port};
    event(ACCEPTED, i, (const uint8_t *)from, sizeof from);
    return ERR_OK;
}

static struct tcp_pcb *listeners[65536];

bool gateway_listen(uint16_t port) {
    struct tcp_pcb *p = tcp_new();
    if (!p)
        return false;
    ip_set_option(p, SOF_REUSEADDR);  // connections of this port may be there
    if (tcp_bind(p, IP_ADDR_ANY, port) != ERR_OK)
        return false;
    p = tcp_listen(p);
    tcp_accept(p, on_accept);
    listeners[port] = p;
    return p;
}

void gateway_listen_no_more(uint16_t port) {  // connections that are accepted stay
    tcp_close(listeners[port]);
}

int gateway_connect(uint32_t ip, uint16_t from_port, uint16_t port, uint32_t ms) {  // -1 = not possible
    now = ms;
    struct tcp_pcb *p = tcp_new();
    int i = p ? use(p) : -1;
    if (i < 0) {
        if (p)
            tcp_abort(p);
        return -1;
    }
    ip_addr_t to = {ip};
    ip_set_option(p, SOF_REUSEADDR);
    if (tcp_bind(p, IP_ADDR_ANY, from_port) == ERR_OK && tcp_connect(p, &to, port, on_connect) == ERR_OK)
        return i;
    forget(i);
    tcp_abort(p);
    return -1;
}

uint32_t gateway_room(int i) {
    struct tcp_pcb *p = connections[i].pcb;
    return p && tcp_sndqueuelen(p) < TCP_SND_QUEUELEN - 50 ? tcp_sndbuf(p) : 0;
}

bool gateway_write(int i, const uint8_t *data, uint32_t n) {
    struct tcp_pcb *p = connections[i].pcb;
    bool good = tcp_write(p, data, n, TCP_WRITE_FLAG_COPY) == ERR_OK;
    tcp_output(p);
    return good;
}

void gateway_read(int i, uint32_t n) {  // so much of the data has found its place. Too late if both sides have ended
    for (uint32_t part; connections[i].used && n; n -= part)
        tcp_recved(connections[i].pcb, part = LWIP_MIN(n, 65535));
}

bool gateway_end(int i) {
    if (tcp_shutdown(connections[i].pcb, 0, 1) != ERR_OK)
        return false;
    connections[i].ends = true;
    both_ended(i);
    return true;
}

void gateway_abort(int i) {
    struct tcp_pcb *p = connections[i].pcb;
    if (!p)
        return;
    forget(i);
    tcp_abort(p);
}
