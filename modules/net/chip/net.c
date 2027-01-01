// SPDX-License-Identifier: MIT
// TCP/IP next to the Wi-Fi firmware: lwIP owns the network interface, the Pico has sockets made of
// ring buffers, see ../DESIGN.md. Packets are only stored in the interrupt of the firmware; lwIP and
// the calls of the Pico run in the main loop.
#include "cyw_chip.h"
#include "firmware.h"
#include "rom.h"
#include "lwip/dhcp.h"
#include "lwip/dns.h"
#include "lwip/etharp.h"
#include "lwip/init.h"
#include "lwip/tcp.h"
#include "lwip/timeouts.h"
#include "lwip/udp.h"
#include "netif/ethernet.h"
#include "../cyw_net_types.h"
#if CYW_NET_BLUETOOTH
#include "../../bluetooth/chip/bt.h"
#else  // as if it never had anything to do
enum { BT_POLL_US = 10000 };
static void bt_loop(void) {}
static bool bt_idle(void) { return true; }
#endif

_Static_assert(!(CYW_NET_RX_BYTES & (CYW_NET_RX_BYTES - 1)) && !(CYW_NET_TX_BYTES & (CYW_NET_TX_BYTES - 1)),
               "the rings need a power of two");
_Static_assert(CYW_NET_RX_BYTES >= 2 * CYW_NET_MSS && CYW_NET_TX_BYTES >= 2 * CYW_NET_MSS, "rings too small");

CYW_SHARED(net_status_t, status[CYW_NET_SOCKETS]);
CYW_SHARED(net_control_t, control[CYW_NET_SOCKETS]);
CYW_SHARED(net_ring_t, rings[CYW_NET_SOCKETS]);
CYW_SHARED(net_address_t, address);
CYW_SHARED(net_name_t, name);
CYW_SHARED(net_health_t, health);
CYW_SHARED(volatile uint32_t, loss);  // for tests: drops this many of 256 frames in each direction

static volatile net_control_t *const pico = control;  // changes at any time

static struct {
    uint8_t kind;
    bool end_wanted, end_sent;   // our FIN
    bool from_backlog;
    union {
        struct tcp_pcb *tcp;
        struct udp_pcb *udp;
    };
    uint32_t rx_told;   // up to here lwIP knows that the ring is free again
    uint32_t tx_given;  // up to here lwIP has it
    uint32_t closed_at;
} sockets[CYW_NET_SOCKETS];

static net_control_t seen[CYW_NET_SOCKETS];  // what the last round of the main loop worked with

enum { LINGER_MS = 20000 };  // after close: as long the rest may take

static struct netif nif;
static bool started;
static uint32_t secret[8], random_state;

// What was written before must be there before what is written next: the Pico reads at any time
static inline void publish(void) {
    __asm volatile("dmb" ::: "memory");
}

// ---- Platform of lwIP ---------------------------------------------------------------------------

void net_assert(const char *file, int line) {
    if (!health.lwip_assert)
        printf("lwIP: %s:%d\n", file, line);
    health.lwip_assert = line;
}

static void digest(uint32_t to[4], const uint32_t from[4]) {
    uint32_t context[26];
    CYW_ROM(ROM_MD5_INIT, (uint32_t)context);
    CYW_ROM(ROM_MD5_UPDATE, (uint32_t)context, from, 16);
    CYW_ROM(ROM_MD5_UPDATE, (uint32_t)context, secret, sizeof secret);
    CYW_ROM(ROM_MD5_FINAL, (uint32_t)to, context);
}

// For ports, and transaction numbers of DNS and DHCP
uint32_t net_random(void) {
    uint32_t x[4] = {++random_state, cyw_cycles(), ~0u, 0};
    digest(x, x);
    return x[0];
}

uint32_t net_isn(uint32_t from, uint32_t from_port, uint32_t to, uint32_t to_port) {  // RFC 6528
    uint32_t x[4] = {from, to, from_port << 16 | to_port, 0};
    digest(x, x);
    return x[0] + cyw_time_us() / 4;
}

sys_prot_t sys_arch_protect(void) {
    return cyw_lock();
}

void sys_arch_unprotect(sys_prot_t was) {
    cyw_unlock(was);
}

u32_t sys_now(void) {
    return cyw_time_ms();
}

// ---- Packets ------------------------------------------------------------------------------------

#define QUEUE 16  // more than PBUF_POOL_SIZE, so it is never full
_Static_assert(QUEUE > PBUF_POOL_SIZE, "");
static struct pbuf *queue[QUEUE];
static volatile uint32_t queue_in, queue_out;

static bool unlucky(void) {  // not for secrets, and it must be fast
    static uint32_t x = 1;
    x = x * 1664525u + 1013904223u;
    return x >> 24 < loss;
}

// The network belongs to this program. Only what is no IP goes on to the Pico: events of the firmware and keys.
bool cyw_wifi_on_packet(const uint8_t *frame, uint32_t bytes) {
    uint32_t type = frame[12] << 8 | frame[13];
    if (type != 0x0800 && type != 0x0806)
        return type == 0x86dd;
    bool multicast = frame[0] & 1 && frame[0] != 0xff;
    if (!started || multicast || unlucky())
        return true;
    struct pbuf *p = bytes <= PBUF_POOL_BUFSIZE ? pbuf_alloc(PBUF_RAW, bytes, PBUF_POOL) : NULL;
    if (!p) {
        health.no_room++;
        return true;
    }
    memcpy(p->payload, frame, bytes);
    queue[queue_in % QUEUE] = p;
    queue_in++;
    health.frames_in++;
    return true;
}

// Like cyw_wifi_send_packet(), but collects the parts of the packet
static err_t link_out(struct netif *n, struct pbuf *p) {
    if (unlucky())
        return ERR_OK;
    uint32_t was = cyw_lock();
    uint32_t *wl = FW_WL;
    fw_packet_t *to = fw_packet_new(((uint32_t *)wl[1])[5], p->tot_len);
    cyw_unlock(was);
    if (!to) {
        health.no_send++;
        return ERR_MEM;  // lwIP sends it again later
    }
    pbuf_copy_partial(p, to->data, p->tot_len, 0);
    was = cyw_lock();
    int e = fw_packet_send(wl[2], to, 0);
    cyw_unlock(was);
    if (e)
        health.no_send++;
    else
        health.frames_out++;
    return e ? ERR_MEM : ERR_OK;
}

static err_t link_init(struct netif *n) {
    n->name[0] = 'w';
    n->name[1] = 'l';
    n->hostname = "cyw43-fun";
    n->mtu = 1500;
    n->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP | NETIF_FLAG_ETHERNET;
    n->output = etharp_output;
    n->linkoutput = link_out;
    return ERR_OK;
}

static void tell_address(struct netif *n) {
    address.mask = n->netmask.addr;
    address.gateway = n->gw.addr;
    address.dns = dns_getserver(0)->addr;
    address.ip = netif_is_link_up(n) ? n->ip_addr.addr : 0;
}

// ---- TCP ----------------------------------------------------------------------------------------

static int error_of(err_t e) {
    switch (e) {
    case ERR_OK: return NET_OK;
    case ERR_USE: return NET_E_IN_USE;
    case ERR_RTE: return NET_E_ROUTE;
    case ERR_RST: return NET_E_RESET;
    case ERR_ABRT: return NET_E_TIMEOUT;  // lwIP gave up
    case ERR_VAL:
    case ERR_ARG: return NET_E_ARGUMENT;
    case ERR_ISCONN:
    case ERR_CONN: return NET_E_STATE;
    default: return NET_E_MEMORY;
    }
}

static int index_of(void *arg) {
    return (int)(uintptr_t)arg;
}

static void release(int i) {
    memset(&sockets[i], 0, sizeof sockets[i]);
    status[i].state = NET_FREE;
}

// lwIP has let the connection go, or must not tell about it any more
static void ended(int i, int error) {
    sockets[i].tcp = NULL;
    status[i].error = error;
    status[i].eof = true;
    if (status[i].state == NET_CLOSING || (error && status[i].parent))  // nobody has it, or not yet
        release(i);
    else
        status[i].state = NET_ENDED;
}

static void forget(struct tcp_pcb *p) {
    tcp_arg(p, NULL);
    tcp_recv(p, NULL);
    tcp_sent(p, NULL);
    tcp_err(p, NULL);
}

static void give_up(int i) {
    struct tcp_pcb *p = sockets[i].tcp;
    if (p) {
        forget(p);
        tcp_abort(p);
    }
    release(i);
}

// Both sides have ended and everything is acknowledged: from here lwIP can free the connection without telling us
static void maybe_over(int i) {
    struct tcp_pcb *p = sockets[i].tcp;
    if (status[i].eof && sockets[i].end_sent && status[i].tx_out == sockets[i].tx_given) {
        forget(p);
        ended(i, NET_OK);
    }
}

static err_t on_recv(void *arg, struct tcp_pcb *p, struct pbuf *b, err_t e) {
    int i = index_of(arg);
    if (!b) {
        publish();
        status[i].eof = true;
        maybe_over(i);
        return ERR_OK;
    }
    if (status[i].state == NET_CLOSING) {  // nobody will read it: the other side gets a reset
        pbuf_free(b);
        give_up(i);
        return ERR_ABRT;
    }
    uint32_t in = status[i].rx_in, at = in % CYW_NET_RX_BYTES, n = b->tot_len;
    uint32_t first = LWIP_MIN(n, CYW_NET_RX_BYTES - at);
    pbuf_copy_partial(b, rings[i].rx + at, first, 0);  // it fits, TCP_WND is not larger than the ring
    if (n > first)
        pbuf_copy_partial(b, rings[i].rx, n - first, first);
    pbuf_free(b);
    publish();
    status[i].rx_in = in + n;
    return ERR_OK;
}

static err_t on_sent(void *arg, struct tcp_pcb *p, u16_t n) {
    int i = index_of(arg);
    status[i].tx_out += n;
    maybe_over(i);
    return ERR_OK;
}

static void on_error(void *arg, err_t e) {
    int i = index_of(arg);
    bool refused = e == ERR_RST && status[i].state == NET_CONNECTS;
    ended(i, refused ? NET_E_REFUSED : e == ERR_CLSD ? NET_OK : error_of(e));
}

static void addresses(int i) {
    struct tcp_pcb *p = sockets[i].tcp;
    status[i].local_ip = p->local_ip.addr;
    status[i].local_port = p->local_port;
    status[i].remote_ip = p->remote_ip.addr;
    status[i].remote_port = p->remote_port;
}

static err_t on_connect(void *arg, struct tcp_pcb *p, err_t e) {
    int i = index_of(arg);
    addresses(i);
    status[i].state = NET_CONNECTED;
    return ERR_OK;
}

static void use_tcp(int i, struct tcp_pcb *p) {
    sockets[i].tcp = p;
    tcp_arg(p, (void *)(uintptr_t)i);
    tcp_recv(p, on_recv);
    tcp_sent(p, on_sent);
    tcp_err(p, on_error);
}

// The indexes of the Pico go on from where the last user of the socket stopped; ours start there
static int take_free(int kind) {
    for (int i = 0; i < CYW_NET_SOCKETS; i++) {
        if (status[i].state != NET_FREE)
            continue;
        status[i] = (net_status_t){.rx_in = pico[i].rx_out, .tx_out = pico[i].tx_in};
        sockets[i].kind = kind;
        sockets[i].rx_told = status[i].rx_in;
        sockets[i].tx_given = status[i].tx_out;
        return i;
    }
    return NET_E_SOCKETS;
}

static err_t on_accept(void *arg, struct tcp_pcb *p, err_t e) {
    if (e != ERR_OK || !p)
        return ERR_VAL;
    int i = take_free(NET_TCP);
    if (i < 0)
        return ERR_MEM;  // lwIP resets the connection
    use_tcp(i, p);
    tcp_backlog_delayed(p);
    sockets[i].from_backlog = true;
    addresses(i);
    status[i].parent = index_of(arg) + 1;
    status[i].state = NET_CONNECTED;
    return ERR_OK;
}

static void step_tcp(int i) {
    struct tcp_pcb *p = sockets[i].tcp;
    uint32_t state = status[i].state;
    if (!p || (state != NET_CONNECTED && state != NET_CLOSING))
        return;
    uint32_t eaten = pico[i].rx_out - sockets[i].rx_told;
    if (eaten) {
        sockets[i].rx_told += eaten;
        tcp_recved(p, eaten);
    }
    uint32_t left;
    bool moved = false;
    while ((left = pico[i].tx_in - sockets[i].tx_given)) {
        uint32_t at = sockets[i].tx_given % CYW_NET_TX_BYTES;
        uint32_t n = LWIP_MIN(LWIP_MIN(left, CYW_NET_TX_BYTES - at), tcp_sndbuf(p));
        // No copy: the ring keeps the bytes until they are acknowledged
        if (!n || tcp_write(p, rings[i].tx + at, n, n < left ? TCP_WRITE_FLAG_MORE : 0) != ERR_OK)
            break;  // again after the next acknowledgement
        sockets[i].tx_given += n;
        moved = true;
    }
    if (moved)
        tcp_output(p);
    if (!left && sockets[i].end_wanted && !sockets[i].end_sent && tcp_shutdown(p, 0, 1) == ERR_OK) {
        sockets[i].end_sent = true;
        maybe_over(i);
    }
    if (status[i].state != NET_CLOSING)
        return;
    if (!left && status[i].tx_out == sockets[i].tx_given) {  // nothing in the ring is needed any more
        forget(p);
        if (tcp_close(p) == ERR_OK)
            release(i);
        else
            use_tcp(i, p);  // no memory for the FIN now
    } else if (cyw_time_ms() - sockets[i].closed_at > LINGER_MS)
        give_up(i);
}

// ---- UDP ----------------------------------------------------------------------------------------

static void on_datagram(void *arg, struct udp_pcb *u, struct pbuf *b, const ip_addr_t *from, u16_t port) {
    int i = index_of(arg);
    uint32_t in = status[i].rx_in, n = b->tot_len, size = sizeof(net_datagram_t) + ((n + 3) & ~3u);
    if (size > CYW_NET_RX_BYTES - (in - pico[i].rx_out))
        status[i].lost++;
    else {
        *(net_datagram_t *)(rings[i].rx + in % CYW_NET_RX_BYTES) = (net_datagram_t){from->addr, port, n};
        uint32_t at = (in + sizeof(net_datagram_t)) % CYW_NET_RX_BYTES, first = LWIP_MIN(n, CYW_NET_RX_BYTES - at);
        pbuf_copy_partial(b, rings[i].rx + at, first, 0);
        if (n > first)
            pbuf_copy_partial(b, rings[i].rx, n - first, first);
        publish();
        status[i].rx_in = in + size;
    }
    pbuf_free(b);
}

static void step_udp(int i) {
    while (pico[i].tx_in != status[i].tx_out) {
        uint32_t out = status[i].tx_out;
        net_datagram_t h = *(net_datagram_t *)(rings[i].tx + out % CYW_NET_TX_BYTES);
        struct pbuf *b = pbuf_alloc(PBUF_TRANSPORT, h.bytes, PBUF_RAM);
        if (!b)
            return;  // again in the next round
        uint32_t at = (out + sizeof h) % CYW_NET_TX_BYTES, first = LWIP_MIN(h.bytes, CYW_NET_TX_BYTES - at);
        memcpy(b->payload, rings[i].tx + at, first);
        memcpy((uint8_t *)b->payload + first, rings[i].tx, h.bytes - first);
        ip_addr_t to = {h.ip};
        err_t e = udp_sendto(sockets[i].udp, b, &to, h.port);
        pbuf_free(b);
        if (e != ERR_OK)
            status[i].error = error_of(e);
        status[i].local_port = sockets[i].udp->local_port;
        publish();
        status[i].tx_out = out + sizeof h + ((h.bytes + 3) & ~3u);
    }
    if (status[i].state == NET_CLOSING) {
        udp_remove(sockets[i].udp);
        release(i);
    }
}

// ---- Calls of the Pico --------------------------------------------------------------------------

static bool used(uint32_t i) {
    return i < CYW_NET_SOCKETS && status[i].state != NET_FREE && status[i].state != NET_CLOSING;
}

CYW_CALL(void, begin, const net_setup_t *setup) {
    memcpy(secret, setup->seed, sizeof secret);
    lwip_init();
    netif_add(&nif, NULL, NULL, NULL, NULL, link_init, ethernet_input);
    memcpy(nif.hwaddr, setup->mac, 6);
    nif.hwaddr_len = 6;
    netif_set_status_callback(&nif, tell_address);
    netif_set_default(&nif);
    netif_set_up(&nif);
    started = true;
}

// The Pico has joined a network or lost it. fixed->ip 0 = ask DHCP
CYW_CALL(int, link, bool up, const net_address_t *fixed) {
    netif_set_link_down(&nif);
    dhcp_release_and_stop(&nif);
    netif_set_addr(&nif, IP4_ADDR_ANY4, IP4_ADDR_ANY4, IP4_ADDR_ANY4);
    int e = NET_OK;
    if (up) {
        netif_set_link_up(&nif);
        if (fixed->ip) {
            ip4_addr_t ip = {fixed->ip}, mask = {fixed->mask}, gateway = {fixed->gateway};
            ip_addr_t dns = {fixed->dns};
            dns_setserver(0, &dns);
            netif_set_addr(&nif, &ip, &mask, &gateway);
        } else
            e = error_of(dhcp_start(&nif));
    }
    tell_address(&nif);
    return e;
}

CYW_CALL(int, open, uint32_t kind) {
    int i = take_free(kind);
    if (i < 0)
        return i;
    if (kind == NET_UDP) {
        struct udp_pcb *u = udp_new();
        if (!u)
            return NET_E_MEMORY;
        udp_recv(u, on_datagram, (void *)(uintptr_t)i);
        sockets[i].udp = u;
    } else {
        struct tcp_pcb *p = tcp_new();
        if (!p)
            return NET_E_MEMORY;
        use_tcp(i, p);
    }
    status[i].state = NET_OPEN;
    return i;
}

CYW_CALL(int, bind, uint32_t i, uint32_t ip, uint32_t port) {
    if (!used(i) || status[i].state != NET_OPEN)
        return NET_E_STATE;
    ip_addr_t a = {ip};
    bool udp = sockets[i].kind == NET_UDP;
    err_t e = udp ? udp_bind(sockets[i].udp, &a, port) : tcp_bind(sockets[i].tcp, &a, port);
    status[i].local_ip = ip;
    status[i].local_port = udp ? sockets[i].udp->local_port : sockets[i].tcp->local_port;
    return error_of(e);
}

CYW_CALL(int, listen, uint32_t i, uint32_t backlog) {
    if (!used(i) || sockets[i].kind != NET_TCP || status[i].state != NET_OPEN)
        return NET_E_STATE;
    err_t e;
    struct tcp_pcb *p = tcp_listen_with_backlog_and_err(sockets[i].tcp, LWIP_MIN(LWIP_MAX(backlog, 1), 255), &e);
    if (!p)
        return error_of(e);
    sockets[i].tcp = p;
    tcp_accept(p, on_accept);
    status[i].local_port = p->local_port;
    status[i].state = NET_LISTENS;
    return NET_OK;
}

// UDP: only sets the other side. TCP: status tells how it ends
CYW_CALL(int, connect, uint32_t i, uint32_t ip, uint32_t port) {
    if (!used(i) || status[i].state != NET_OPEN)
        return NET_E_STATE;
    ip_addr_t a = {ip};
    if (sockets[i].kind == NET_UDP) {
        struct udp_pcb *u = sockets[i].udp;
        err_t e = udp_connect(u, &a, port);
        status[i].remote_ip = ip;
        status[i].remote_port = port;
        status[i].local_port = u->local_port;
        return error_of(e);
    }
    status[i].state = NET_CONNECTS;
    err_t e = tcp_connect(sockets[i].tcp, &a, port, on_connect);
    if (e != ERR_OK)
        status[i].state = NET_OPEN;
    return error_of(e);
}

// accept(): the Pico has found socket i with a parent
CYW_CALL(int, take, uint32_t i) {
    if (!used(i) || !status[i].parent)
        return NET_E_STATE;
    status[i].parent = 0;
    if (sockets[i].tcp && sockets[i].from_backlog)
        tcp_backlog_accepted(sockets[i].tcp);
    sockets[i].from_backlog = false;
    return NET_OK;
}

CYW_CALL(int, option, uint32_t i, uint32_t what, bool on) {
    if (!used(i))
        return NET_E_STATE;
    struct tcp_pcb *p = sockets[i].tcp;  // the options of IP are at the same place in udp_pcb
    uint32_t bit = what == NET_REUSE ? SOF_REUSEADDR : what == NET_KEEPALIVE ? SOF_KEEPALIVE : SOF_BROADCAST;
    if (!p)
        return NET_OK;  // has ended
    if (what == NET_NODELAY) {
        if (sockets[i].kind != NET_TCP || status[i].state == NET_LISTENS)
            return NET_E_ARGUMENT;
        if (on)
            tcp_nagle_disable(p);
        else
            tcp_nagle_enable(p);
    } else if (on)
        ip_set_option(p, bit);
    else
        ip_reset_option(p, bit);
    return NET_OK;
}

CYW_CALL(int, end, uint32_t i) {  // shutdown() of the sending side
    if (!used(i) || sockets[i].kind != NET_TCP || status[i].state != NET_CONNECTED)
        return NET_E_STATE;
    sockets[i].end_wanted = true;
    return NET_OK;
}

CYW_CALL(int, close, uint32_t i) {
    if (!used(i))
        return NET_E_STATE;
    uint32_t state = status[i].state;
    if (state == NET_LISTENS) {
        tcp_close(sockets[i].tcp);
        for (int k = 0; k < CYW_NET_SOCKETS; k++)
            if (status[k].state != NET_FREE && status[k].parent == i + 1)
                give_up(k);
        release(i);
    } else if (sockets[i].kind == NET_TCP && state != NET_CONNECTED)
        give_up(i);
    else {
        sockets[i].closed_at = cyw_time_ms();
        status[i].state = NET_CLOSING;  // step_tcp() and step_udp() go on
    }
    return NET_OK;
}

static uint32_t asked;
static void on_name(const char *text, const ip_addr_t *found, void *arg) {
    if ((uint32_t)(uintptr_t)arg != asked)
        return;  // the Pico has given up this question
    name.ip = found ? found->addr : 0;
    publish();
    name.state = found ? NAME_FOUND : NAME_UNKNOWN;
}

CYW_CALL(int, resolve, const char text[CYW_NET_NAME]) {
    ip_addr_t a;
    name.state = NAME_WAITS;
    asked++;
    err_t e = dns_gethostbyname(text, &a, on_name, (void *)(uintptr_t)asked);
    if (e == ERR_OK)
        on_name(text, &a, (void *)(uintptr_t)asked);
    return e == ERR_INPROGRESS ? NET_OK : error_of(e);
}

// ---- Main loop ----------------------------------------------------------------------------------

static void wake(void) {}  // the timer only ends cyw_sleep()

void cyw_setup(void) {
    cyw_timer(BT_POLL_US, wake);
}

static bool idle(void) {
    if (queue_in != queue_out || CYW_BOX->seq != CYW_BOX->done || !bt_idle())
        return false;
    for (int i = 0; i < CYW_NET_SOCKETS; i++)
        if (status[i].state != NET_FREE && (pico[i].rx_out != seen[i].rx_out || pico[i].tx_in != seen[i].tx_in))
            return false;
    return true;
}

void cyw_loop(void) {
    while (queue_in != queue_out) {
        struct pbuf *p = queue[queue_out % QUEUE];
        queue_out++;
        if (nif.input(p, &nif) != ERR_OK)
            pbuf_free(p);
    }
    if (started)
        sys_check_timeouts();
    for (int i = 0; i < CYW_NET_SOCKETS; i++) {
        seen[i].rx_out = pico[i].rx_out;
        seen[i].tx_in = pico[i].tx_in;
        if (status[i].state == NET_FREE)
            continue;
        if (sockets[i].kind == NET_UDP)
            step_udp(i);
        else
            step_tcp(i);
    }
    bt_loop();
    health.stack_left = cyw_stack_left();
    uint32_t was = cyw_lock();  // an interrupt from here on ends the sleep at once
    if (idle())
        cyw_sleep();
    cyw_unlock(was);
}
