// SPDX-License-Identifier: MIT
// TCP/IP next to the Wi-Fi firmware: lwIP owns the network interface, the Pico has sockets made of
// ring buffers, see docs/protocols.md. Packets are only stored in the interrupt of the firmware; lwIP and
// the calls of the Pico run in the main loop.
#include <string.h>
#include "net.h"
#include "../sockets/clock.h"
#include "lwip/apps/sntp.h"
#include "rom.h"
#include "lwip_hooks.h"
#include "lwip/dhcp.h"
#include "lwip/dns.h"
#include "lwip/etharp.h"
#include "lwip/init.h"
#include "lwip/timeouts.h"
#include "netif/ethernet.h"
#if CYW_NET_BARE
#include "../wifi/join.h"
#endif
#if CYW_NET_MDNS
#include "../../addons/mdns/net_mdns.h"
#endif
#if CYW_NET_BLUETOOTH
#include "../../addons/bluetooth/chip/bt.h"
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

volatile net_control_t *const pico = control;

net_socket_t sockets[CYW_NET_SOCKETS];

static bool busy;  // a listening socket or key.c has more to do
static net_control_t seen[CYW_NET_SOCKETS];  // what the last round of the main loop worked with

enum { LINGER_MS = 20000 };  // after close: as long the rest may take
enum { YOUNG_MS = 1500 };    // the first request of a new connection should be here by then

#if CYW_NET_BARE
#define PROGRAM_START 0
#else
void cyw_start(void);  // the first function of the program
#define PROGRAM_START ((uint32_t)cyw_start & ~1u)
#endif
static struct netif nif;
struct netif *net_interfaces[2] = {&nif};
static bool started;
static uint32_t secret[8], random_state;

// ---- Platform of lwIP ---------------------------------------------------------------------------

__attribute__((noinline)) void net_assert(void) {
    if (!health.lwip_assert)
        health.lwip_assert = ((uint32_t)__builtin_return_address(0) & ~1u) - 2 - PROGRAM_START;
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

// Multicast groups of this network that somebody here wants: all hosts (IGMP asks there) and multicast DNS
static bool wanted_group(const uint8_t *to) {
#if CYW_NET_MDNS
    static const uint8_t start[5] = {0x01, 0x00, 0x5e, 0x00, 0x00};
    return !memcmp(to, start, sizeof start) && (to[5] == 1 || to[5] == 251);
#else
    return false;
#endif
}

// Two devices can have one address by mistake, and both answer. lwIP would take the last answer; this keeps the first
// one for a second, as Linux does. Else all packets to a gateway get lost if the other device is slower
static bool second_answer(const uint8_t *arp, uint32_t interface) {
    static struct {
        uint8_t mac[6], ip[4];
        uint32_t at;
    } firsts[2];  // both networks may have the same addresses
    enum { ANSWER = 2, KEEP_MS = 1000 };
    __typeof__(firsts[0]) *first = &firsts[interface];
    const uint8_t *mac = arp + 8, *ip = arp + 14;
    uint32_t now = cyw_time_ms();
    if (arp[7] != ANSWER)
        return false;
    if (!memcmp(first->ip, ip, sizeof first->ip) && now - first->at < KEEP_MS)
        return memcmp(first->mac, mac, sizeof first->mac);
    memcpy(first->mac, mac, sizeof first->mac);
    memcpy(first->ip, ip, sizeof first->ip);
    first->at = now;
    return false;
}

bool net_frame(const uint8_t *frame, uint32_t bytes, uint32_t interface) {
    uint32_t type = frame[12] << 8 | frame[13];
    if (type != 0x0800 && type != 0x0806)
        return type == 0x86dd;
    bool multicast = frame[0] & 1 && frame[0] != 0xff && !wanted_group(frame);
    struct netif *n = net_interfaces[interface];
    if (!started || !n || multicast || unlucky())
        return true;
    if (type == 0x0806 && bytes >= 42 && second_answer(frame + 14, interface))
        return true;
    struct pbuf *p = bytes <= PBUF_POOL_BUFSIZE ? pbuf_alloc(PBUF_RAW, bytes, PBUF_POOL) : NULL;
    if (!p) {
        health.no_room++;
        return true;
    }
    memcpy(p->payload, frame, bytes);
    p->if_idx = netif_get_index(n);
    queue[queue_in % QUEUE] = p;
    queue_in++;
    health.frames_in++;
    return true;
}

static err_t out(struct netif *n, struct pbuf *p) {
    return unlucky() ? ERR_OK : link_out(n, p);
}

err_t net_link_init(struct netif *n) {
    n->name[0] = 'w';
    n->name[1] = 'l';
    n->hostname = "cyw43-fun";
    n->mtu = 1500;
    n->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP | NETIF_FLAG_ETHERNET | NETIF_FLAG_IGMP;
    n->output = etharp_output;
    n->linkoutput = out;
    return ERR_OK;
}

#ifdef CYW_NET_TLS
static uint32_t asked_as;  // our address when the time was asked. 0 = ask as soon as there is one

static void ask_time(void) {  // now, and then every hour
    sntp_stop();
    sntp_setservername(0, CYW_NET_TIME_SERVER);
    sntp_init();
}
#endif

static void tell_address(struct netif *n) {
    address.mask = n->netmask.addr;
    address.gateway = n->gw.addr;
    address.dns = dns_getserver(0)->addr;
    address.ip = netif_is_link_up(n) ? n->ip_addr.addr : 0;
#ifdef CYW_NET_TLS
    if (address.ip && address.ip != asked_as) {
        asked_as = address.ip;
        ask_time();
    }
#endif
#if CYW_NET_MDNS
    net_mdns_address(address.ip);
#endif
}

// ---- Pings --------------------------------------------------------------------------------------

#ifdef CYW_NET_MQTT
static void ping_heard(int i) {
    sockets[i].ping.heard = true;
}

static uint32_t ping_part(int i, uint32_t acknowledged) {
    return ping_acknowledged(&sockets[i].ping, acknowledged);
}

// False = it has ended the connection
static bool step_ping(int i, uint32_t unread, bool sent) {
    net_ping_t *p = &sockets[i].ping;
    p->sent |= sent;
    if (status[i].state != NET_CONNECTED)
        return true;
    if (!ping_round(p, unread > CYW_NET_RX_BYTES / 2, cyw_time_ms())) {
        net_give_up(i, NET_E_TIMEOUT);
        return false;
    }
    uint32_t unacked = sockets[i].unacked;
    if (ping_due(p) && pico[i].whole == sockets[i].tx_given && net_writable(i) >= sizeof p->bytes &&
        net_write(i, &p->bytes, sizeof p->bytes, TCP_WRITE_FLAG_COPY)) {
        ping_sent(p, unacked);
        net_flush(i);
    }
    return true;
}
#else
static void ping_heard(int i) {}
static uint32_t ping_part(int i, uint32_t acknowledged) { return 0; }
static bool step_ping(int i, uint32_t unread, bool sent) { return true; }
#endif

// ---- TCP ----------------------------------------------------------------------------------------

int net_error(err_t e) {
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
    if (net_tls(i))
        tls_free(i);
    memset(&sockets[i], 0, sizeof sockets[i]);
    status[i].state = NET_FREE;
}

void net_over(int i, int error) {
    sockets[i].tcp = NULL;
    if (net_tls(i))
        tls_over(i);
    if (!sockets[i].owned) {
        release(i);
        return;
    }
    if (sockets[i].protocol)
        error = sockets[i].protocol->gone(i, error);
    status[i].error = error;
    publish();
    status[i].eof = true;
    publish();
    status[i].state = NET_ENDED;
}

static void forget(struct tcp_pcb *p) {
    tcp_arg(p, NULL);
    tcp_recv(p, NULL);
    tcp_sent(p, NULL);
    tcp_err(p, NULL);
}

void net_give_up(int i, int error) {
    struct tcp_pcb *p = sockets[i].tcp;
    if (p) {
        forget(p);
        tcp_abort(p);
    }
    net_over(i, error);
}

// Both sides have ended and everything is acknowledged: from here lwIP can free the connection without telling us
static void maybe_over(int i) {
    if (sockets[i].end_received && sockets[i].end_sent && !sockets[i].unacked) {
        forget(sockets[i].tcp);
        net_over(i, NET_OK);
    }
}

void net_window(int i, uint32_t room) {
    struct tcp_pcb *p = sockets[i].tcp;
    room = LWIP_MIN(room, TCP_WND);
    if (room > p->rcv_wnd)
        tcp_recved(p, room - p->rcv_wnd);
}

uint32_t net_writable(int i) {
    return net_tls(i) ? tls_room(i) : tcp_sndbuf(sockets[i].tcp);
}

bool net_write(int i, const void *data, uint32_t bytes, uint8_t flags) {
    if (net_tls(i))
        tls_write(i, data, bytes);
    else if (tcp_write(sockets[i].tcp, data, bytes, flags) != ERR_OK)
        return false;  // again after the next acknowledgement
    sockets[i].unacked += bytes;
    return true;
}

void net_flush(int i) {
    if (net_tls(i))
        tls_flush(i);
    tcp_output(sockets[i].tcp);
}

void net_end(int i) {
    if (sockets[i].end_sent || tcp_shutdown(sockets[i].tcp, 0, 1) != ERR_OK)
        return;
    sockets[i].end_sent = true;
    maybe_over(i);
}

void net_ring_put(int i, uint32_t count, const void *data, uint32_t bytes) {
    uint32_t at = count % CYW_NET_RX_BYTES, first = LWIP_MIN(bytes, CYW_NET_RX_BYTES - at);
    memcpy(rings[i].rx + at, data, first);
    memcpy(rings[i].rx, (const uint8_t *)data + first, bytes - first);
}

static void received(int i, const uint8_t *data, uint32_t bytes) {
    if (sockets[i].protocol) {
        sockets[i].protocol->received(i, data, bytes);
        return;
    }
    net_ring_put(i, status[i].rx_in, data, bytes);  // it fits, TCP_WND is not larger than the ring
    publish();
    status[i].rx_in += bytes;
}

void net_ended(int i) {
    sockets[i].end_received = true;
    if (!sockets[i].protocol)
        status[i].eof = true;
    maybe_over(i);
}

static err_t on_recv(void *arg, struct tcp_pcb *p, struct pbuf *b, err_t e) {
    int i = index_of(arg);
    ping_heard(i);
    if (net_tls(i))
        return tls_received(i, b);
    if (!b) {
        net_ended(i);
        return ERR_OK;
    }
    if (net_swallows(i)) {
        pbuf_free(b);
        return ERR_OK;
    }
    if (status[i].state == NET_CLOSING) {  // nobody will read it: the other side gets a reset
        pbuf_free(b);
        net_give_up(i, NET_OK);
        return ERR_ABRT;
    }
    for (const struct pbuf *part = b; part; part = part->next)
        received(i, part->payload, part->len);
    pbuf_free(b);
    return ERR_OK;
}

static err_t on_sent(void *arg, struct tcp_pcb *p, u16_t bytes) {
    int i = index_of(arg);
    uint32_t n = net_tls(i) ? tls_acknowledged(i, bytes) : bytes;
    sockets[i].unacked -= n;
    if (sockets[i].protocol)
        sockets[i].protocol->sent(i, n);
    else
        status[i].tx_out += n - ping_part(i, n);
    maybe_over(i);
    return ERR_OK;
}

static void on_error(void *arg, err_t e) {
    int i = index_of(arg);
    bool refused = e == ERR_RST && !sockets[i].connected;
    net_over(i, refused ? NET_E_REFUSED : e == ERR_CLSD ? NET_OK : net_error(e));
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
    sockets[i].connected = true;
    if (net_tls(i))
        tls_connected(i);
    else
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

// How long nobody has used a connection that may go if somebody else needs its socket. 0 = it must stay
static uint32_t spare_ms(int i) {
    if (status[i].state == NET_FREE || sockets[i].unacked)  // the end of a reply is on its way
        return 0;
    if (sockets[i].protocol)
        return sockets[i].owned ? 0 : sockets[i].protocol->spare(i);
    return pico[i].spare && status[i].rx_in == pico[i].rx_out ? cyw_time_ms() - sockets[i].spare_since + 1 : 0;
}

// For one more client? A new connection is not given up for the next one before its first request can arrive
bool net_room(void) {
    int room = 0;
    for (int i = 0; i < CYW_NET_SOCKETS; i++)
        room += status[i].state == NET_FREE || spare_ms(i) > YOUNG_MS;
    for (const struct tcp_pcb *p = tcp_active_pcbs; p; p = p->next)
        room -= p->state == SYN_RCVD;  // will need one soon
    return room > 0;
}

static int find_free(void) {
    for (int i = 0; i < CYW_NET_SOCKETS; i++)
        if (status[i].state == NET_FREE)
            return i;
    int spare = NET_E_SOCKETS;
    uint32_t longest = 0;
    for (int i = 0; i < CYW_NET_SOCKETS; i++) {
        uint32_t ms = spare_ms(i);
        if (ms > longest) {
            longest = ms;
            spare = i;
        }
    }
    if (spare >= 0) {
        sockets[spare].owned = false;
        net_give_up(spare, NET_OK);
    }
    return spare;
}

// The indexes of the Pico go on from where the last user of the socket stopped; ours start there
static void start_indexes(int i, int kind) {
    uint32_t rx = pico[i].rx_out, tx = pico[i].tx_in;
    status[i] = (net_status_t){.rx_start = rx, .rx_in = rx, .tx_out = tx};
#ifdef CYW_NET_TLS
    status[i].rx_ahead = rx;
#endif
    sockets[i] = (net_socket_t){.kind = kind, .tx_given = tx};
}

static int take_free(int kind) {
    int i = find_free();
    if (i >= 0)
        start_indexes(i, kind);
    return i;
}

static err_t on_accept(void *arg, struct tcp_pcb *p, err_t e) {
    if (e != ERR_OK || !p)
        return ERR_VAL;
    int i = take_free(NET_TCP), listener = index_of(arg);
    if (i < 0)
        return ERR_MEM;  // lwIP resets the connection
    use_tcp(i, p);
    addresses(i);
    sockets[i].connected = true;
    sockets[i].listener = listener + 1;
    sockets[i].protocol = sockets[listener].protocol;
    if (sockets[i].protocol)
        sockets[i].protocol->accepted(i);  // tells the Pico when it has something for it
    else {
        tcp_backlog_delayed(p);
        static uint32_t came;
        status[i].parent = NET_PARENT(listener, came++);
    }
    status[i].state = NET_CONNECTED;
    return ERR_OK;
}

void net_finish(int i, bool reset) {
    struct tcp_pcb *p = sockets[i].tcp;
    uint32_t now = cyw_time_ms();
    if (!sockets[i].closes_at)
        sockets[i].closes_at = now | 1;
    if (net_tls(i) ? !tls_goodbye(i) : sockets[i].unacked) {  // the records of TLS are copies
        if ((int32_t)(now - sockets[i].closes_at) > LINGER_MS)  // closes_at can be 1 ms ahead
            net_give_up(i, NET_E_TIMEOUT);
    } else if (reset)
        net_give_up(i, NET_OK);
    else {
        forget(p);
        tcp_setprio(p, TCP_PRIO_MIN);  // the other side may take long to close. A new connection can have its place
        if (tcp_close(p) == ERR_OK)
            net_over(i, NET_OK);
        else
            use_tcp(i, p);  // no memory for the FIN now
    }
}

bool net_send(int i, uint32_t to) {
    uint32_t left;
    bool moved = false;
    while ((left = to - sockets[i].tx_given)) {
        uint32_t at = sockets[i].tx_given % CYW_NET_TX_BYTES;
        uint32_t n = LWIP_MIN(LWIP_MIN(left, CYW_NET_TX_BYTES - at), net_writable(i));
        // No copy: the ring keeps the bytes until they are acknowledged
        if (!n || !net_write(i, rings[i].tx + at, n, n < left ? TCP_WRITE_FLAG_MORE : 0))
            break;
        sockets[i].tx_given += n;
        moved = true;
    }
    if (moved)
        net_flush(i);
    return !left;
}

static void step_tcp(int i) {
    struct tcp_pcb *p = sockets[i].tcp;
    uint32_t state = status[i].state;
    if (!p || (state != NET_CONNECTED && state != NET_CLOSING))
        return;
    uint32_t unread = net_swallows(i) ? 0 : net_tls(i) ? tls_uncollected(i) : status[i].rx_in - pico[i].rx_out;
    if (!net_tls(i))  // that has a window of its own
        net_window(i, CYW_NET_RX_BYTES - unread);
    uint32_t given = sockets[i].tx_given;
    bool all = net_send(i, pico[i].tx_in);
    if (!step_ping(i, unread, given != sockets[i].tx_given) || !all)
        return;
    if (sockets[i].end_wanted)
        net_end(i);
    if (status[i].state == NET_CLOSING)
        net_finish(i, unread);  // a reset tells that not everything was read
}

// ---- UDP ----------------------------------------------------------------------------------------

static void on_datagram(void *arg, struct udp_pcb *u, struct pbuf *b, const ip_addr_t *from, u16_t port) {
    int i = index_of(arg);
    uint32_t in = status[i].rx_in, n = b->tot_len, size = sizeof(net_datagram_t) + ((n + 3) & ~3u);
    if (size > CYW_NET_RX_BYTES - (in - pico[i].rx_out))
        status[i].lost++;
    else {
        net_datagram_t h = {from->addr, port, n};
        uint32_t at = in % CYW_NET_RX_BYTES, first = LWIP_MIN(sizeof h, CYW_NET_RX_BYTES - at);
        memcpy(rings[i].rx + at, &h, first);  // it starts anywhere, also just before the end of the ring
        memcpy(rings[i].rx, (uint8_t *)&h + first, sizeof h - first);
        at = (in + sizeof h) % CYW_NET_RX_BYTES;
        first = LWIP_MIN(n, CYW_NET_RX_BYTES - at);
        pbuf_copy_partial(b, rings[i].rx + at, first, 0);
        if (n > first)
            pbuf_copy_partial(b, rings[i].rx, n - first, first);
        publish();
        status[i].rx_in = in + size;
    }
    pbuf_free(b);
}

static void tx_copy(int i, uint32_t count, void *to, uint32_t n) {
    uint32_t at = count % CYW_NET_TX_BYTES, first = LWIP_MIN(n, CYW_NET_TX_BYTES - at);
    memcpy(to, rings[i].tx + at, first);
    memcpy((uint8_t *)to + first, rings[i].tx, n - first);
}

static void step_udp(int i) {
    while (pico[i].tx_in != status[i].tx_out) {
        uint32_t out = status[i].tx_out;
        net_datagram_t h;
        tx_copy(i, out, &h, sizeof h);
        if (h.bytes > CYW_NET_DATAGRAM) {  // the Pico never sends it, and the rest of its ring cannot be read
            status[i].error = NET_E_ARGUMENT;
            status[i].tx_out = pico[i].tx_in;
            break;
        }
        struct pbuf *b = pbuf_alloc(PBUF_TRANSPORT, h.bytes, PBUF_RAM);
        if (!b)
            return;  // again in the next round
        tx_copy(i, out + sizeof h, b->payload, h.bytes);
        ip_addr_t to = {h.ip};
        err_t e = udp_sendto(sockets[i].udp, b, &to, h.port);
        pbuf_free(b);
        if (e != ERR_OK)
            status[i].error = net_error(e);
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

bool net_used(uint32_t i) {
    return i < CYW_NET_SOCKETS && sockets[i].owned;
}

CYW_CALL(void, begin, const net_setup_t *setup) {
    memcpy(secret, setup->seed, sizeof secret);
    lwip_init();
    netif_add(&nif, NULL, NULL, NULL, NULL, net_link_init, ethernet_input);
    memcpy(nif.hwaddr, setup->mac, 6);
    nif.hwaddr_len = 6;
    netif_set_status_callback(&nif, tell_address);
    netif_set_default(&nif);
    netif_set_up(&nif);
#if CYW_NET_MDNS
    net_mdns_begin(&nif);
#endif
    started = true;
}

static net_address_t fixed;  // ip 0 = ask DHCP

int net_link(bool up) {
    netif_set_link_down(&nif);
    dhcp_release_and_stop(&nif);
    for (int i = 0; i < DNS_MAX_SERVERS; i++)
        dns_setserver(i, NULL);  // those of the last network; DHCP and fixed.dns set only as many as they have
    netif_set_addr(&nif, IP4_ADDR_ANY4, IP4_ADDR_ANY4, IP4_ADDR_ANY4);
    int e = NET_OK;
    if (up) {
        netif_set_link_up(&nif);
        if (fixed.ip) {
            ip4_addr_t ip = {fixed.ip}, mask = {fixed.mask}, gateway = {fixed.gateway};
            ip_addr_t dns = {fixed.dns};
            dns_setserver(0, &dns);
            netif_set_addr(&nif, &ip, &mask, &gateway);
        } else
            e = net_error(dhcp_start(&nif));
    }
#ifdef CYW_NET_TLS
    else
        asked_as = 0;  // not above, where the address is gone for a moment also when only the DNS server changes
#endif
    tell_address(&nif);
    return e;
}

// The Pico has joined a network or lost it, or changes the fixed address. address->ip 0 = ask DHCP
CYW_CALL(int, link, bool up, const net_address_t *address) {
    fixed = *address;
#if CYW_NET_BARE
    up = join_up();  // the chip knows it first
#endif
    return net_link(up);
}

// The access point may have begun anew and not know us any more. Then it says so to whoever sends something
CYW_CALL(void, announce, void) {
    if (!ip4_addr_isany_val(*netif_ip4_addr(&nif)))
        etharp_gratuitous(&nif);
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
    sockets[i].owned = true;
    status[i].state = NET_OPEN;
    return i;
}

CYW_CALL(int, bind, uint32_t i, uint32_t ip, uint32_t port) {
    if (!net_used(i) || status[i].state != NET_OPEN)
        return NET_E_STATE;
    ip_addr_t a = {ip};
    bool udp = sockets[i].kind == NET_UDP;
    if (status[i].local_port)  // tcp_bind() would put it into its list again, which then has no end
        return NET_E_ARGUMENT;
    err_t e = udp ? udp_bind(sockets[i].udp, &a, port) : tcp_bind(sockets[i].tcp, &a, port);
    status[i].local_ip = ip;
    status[i].local_port = udp ? sockets[i].udp->local_port : sockets[i].tcp->local_port;
    return net_error(e);
}

CYW_CALL(int, listen, uint32_t i, uint32_t backlog) {
    if (!net_used(i) || sockets[i].kind != NET_TCP || status[i].state != NET_OPEN)
        return NET_E_STATE;
    if (net_tls(i))
        return NET_E_UNSUPPORTED;
    err_t e;
    struct tcp_pcb *p = tcp_listen_with_backlog_and_err(sockets[i].tcp, LWIP_MIN(LWIP_MAX(backlog, 1), 255), &e);
    if (!p)
        return net_error(e);
    sockets[i].tcp = p;
    tcp_accept(p, on_accept);
    status[i].local_port = p->local_port;
    status[i].state = NET_LISTENS;
    return NET_OK;
}

static int start_connect(int i, uint32_t ip, uint32_t port) {
    ip_addr_t a = {ip};
    int e = net_error(tcp_connect(sockets[i].tcp, &a, port, on_connect));
    if (e == NET_OK)
        status[i].state = NET_CONNECTS;
    return e;
}

// UDP: only sets the other side. TCP: status tells how it ends
CYW_CALL(int, connect, uint32_t i, uint32_t ip, uint32_t port) {
    if (!net_used(i) || status[i].state != NET_OPEN)
        return NET_E_STATE;
    if (sockets[i].kind == NET_UDP) {
        struct udp_pcb *u = sockets[i].udp;
        ip_addr_t a = {ip};
        err_t e = udp_connect(u, &a, port);
        status[i].remote_ip = ip;
        status[i].remote_port = port;
        status[i].local_port = u->local_port;
        return net_error(e);
    }
    return start_connect(i, ip, port);
}

#ifdef CYW_NET_MQTT
// A new connection for a socket whose last one has ended, with the same name for TLS. What the Pico has not read is lost
CYW_CALL(int, again, uint32_t i, uint32_t ip, uint32_t port) {
    if (!net_used(i) || status[i].state != NET_ENDED)
        return NET_E_STATE;
    struct tcp_pcb *p = tcp_new();
    if (!p)
        return NET_E_MEMORY;
#ifdef CYW_NET_TLS
    struct net_tls *tls = sockets[i].tls;
#endif
    start_indexes(i, NET_TCP);
    sockets[i].owned = true;
#ifdef CYW_NET_TLS
    sockets[i].tls = tls;
#endif
    use_tcp(i, p);
    int e = start_connect(i, ip, port);
    if (e != NET_OK)
        net_give_up(i, e);  // so that it can be tried again
    return e;
}

// While the connection lasts: sends these bytes when nothing was sent for every_ms, or nothing came. Ends the connection
// when nothing comes for reply_ms after that
CYW_CALL(int, ping, uint32_t i, uint32_t every_ms, uint32_t reply_ms, uint32_t bytes) {
    if (!net_used(i) || sockets[i].kind != NET_TCP || status[i].state != NET_CONNECTED)
        return NET_E_STATE;
    ping_start(&sockets[i].ping, every_ms, reply_ms, bytes, cyw_time_ms());
    return NET_OK;
}
#endif

// accept(): the Pico has found socket i with a parent, and has set its rx_out to rx_start
CYW_CALL(int, take, uint32_t i) {
    if (i >= CYW_NET_SOCKETS || status[i].state == NET_FREE || !status[i].parent)  // free: it was reset just now
        return NET_E_STATE;
    status[i].parent = 0;
    sockets[i].owned = true;
    tcp_backlog_accepted(sockets[i].tcp);
    return NET_OK;
}

CYW_CALL(int, option, uint32_t i, uint32_t what, bool on) {
    if (!net_used(i))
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
    if (!net_used(i) || sockets[i].kind != NET_TCP || status[i].state != NET_CONNECTED)
        return NET_E_STATE;
    if (sockets[i].protocol)
        sockets[i].protocol->end(i);
    else if (net_tls(i))
        return NET_E_UNSUPPORTED;  // TLS 1.2 can only end both directions
    else
        sockets[i].end_wanted = true;
    return NET_OK;
}

static void close_listener(int i) {
    if (sockets[i].protocol && sockets[i].protocol->stop)
        sockets[i].protocol->stop(i);
    tcp_close(sockets[i].tcp);
    for (int k = 0; k < CYW_NET_SOCKETS; k++) {
        if (sockets[k].listener != i + 1)
            continue;
        sockets[k].listener = 0;
        if (!sockets[k].owned)
            net_give_up(k, NET_OK);
    }
    if (sockets[i].protocol && sockets[i].protocol->unlistens)
        sockets[i].protocol->unlistens(i);
    release(i);
}

CYW_CALL(int, close, uint32_t i) {
    if (!net_used(i))
        return NET_E_STATE;
    uint32_t state = status[i].state;
    sockets[i].owned = false;
    if (state == NET_LISTENS)
        close_listener(i);
    else if (sockets[i].kind == NET_TCP && state != NET_CONNECTED)
        net_give_up(i, NET_OK);
    else if (sockets[i].protocol)
        sockets[i].protocol->close(i);
    else
        status[i].state = NET_CLOSING;  // step_tcp() and step_udp() go on
    return NET_OK;
}

CYW_CALL(int, reset, uint32_t i) {  // ends a connection at once. close() has to follow
    if (!net_used(i) || sockets[i].kind != NET_TCP || status[i].state == NET_LISTENS)
        return NET_E_STATE;
    net_give_up(i, NET_E_RESET);
    return NET_OK;
}

static uint32_t asked;
static bool packet_comes;  // lwIP works on a received packet
static void on_name(const char *text, const ip_addr_t *found, void *arg) {
    if ((uint32_t)(uintptr_t)arg != asked)
        return;  // the Pico has given up this question
    name.ip = found ? found->addr : 0;
    publish();
    // Without an address lwIP does not say why. Only a packet can be the answer of a server that there is none.
    // For a name with .local there is no server, and nobody answers if it does not exist
    uint32_t n = strlen(text);
    bool local = n >= 6 && !strcmp(text + n - 6, ".local");
    name.state = found ? NAME_FOUND : packet_comes || local ? NAME_UNKNOWN : NAME_NO_ANSWER;
}

// lwIP sends any name; a server does not answer one with an empty part or one longer than 63, and the Pico would wait
static bool valid_name(const char *text) {
    for (uint32_t part = 0;; text++) {
        if (*text && *text != '.') {
            part++;
            continue;
        }
        if (!part || part > 63)
            return false;
        if (!*text || !text[1])  // a name may end with a dot
            return true;
        part = 0;
    }
}

CYW_CALL(int, resolve, const char text[CYW_NET_NAME]) {
    ip_addr_t a;
    if (!valid_name(text)) {
        name.state = NAME_UNKNOWN;
        return NET_OK;
    }
    name.state = NAME_WAITS;
    asked++;
    err_t e = dns_gethostbyname(text, &a, on_name, (void *)(uintptr_t)asked);
    if (e == ERR_OK)
        on_name(text, &a, (void *)(uintptr_t)asked);
    return e == ERR_INPROGRESS ? NET_OK : net_error(e);
}

// ---- Main loop ----------------------------------------------------------------------------------

static void wake(void) {}  // the timer only ends cyw_sleep()

void cyw_setup(void) {
    cyw_timer(BT_POLL_US, wake);
}

static void count_resent(int i) {
    const struct tcp_pcb *p = sockets[i].tcp;
    if (!p || sockets[i].kind != NET_TCP || status[i].state == NET_LISTENS)
        return;
    if (p->nrtx > sockets[i].resent && p->flags & TF_INFR)
        health.tcp_fast++;
    else if (p->nrtx > sockets[i].resent) {
        health.tcp_timeouts++;
        health.tcp_rto_ms = LWIP_MAX(health.tcp_rto_ms, (uint32_t)sockets[i].rto * TCP_SLOW_INTERVAL);
    }
    sockets[i].resent = p->nrtx;
    sockets[i].rto = p->rto;
}

static bool idle(void) {
    if (busy || !link_idle() || queue_in != queue_out || CYW_BOX->seq != CYW_BOX->done || !bt_idle())
        return false;
    for (int i = 0; i < CYW_NET_SOCKETS; i++)
        if (status[i].state != NET_FREE && (pico[i].rx_out != seen[i].rx_out || pico[i].tx_in != seen[i].tx_in))
            return false;
        else if (net_tls(i) && tls_busy(i))
            return false;
    return true;
}

void cyw_loop(void) {
    uint32_t start = cyw_time_us();
    link_round();
    while (queue_in != queue_out) {
        struct pbuf *p = queue[queue_out % QUEUE];
        queue_out++;
        packet_comes = true;
        struct netif *n = netif_get_by_index(p->if_idx);
        if (n->input(p, n) != ERR_OK)
            pbuf_free(p);
        packet_comes = false;
    }
    if (started)
        sys_check_timeouts();
    busy = key_round();
    for (int i = 0; i < CYW_NET_SOCKETS; i++) {
        if (!pico[i].spare)
            sockets[i].spare_since = cyw_time_ms();
        seen[i].rx_out = pico[i].rx_out;
        seen[i].tx_in = pico[i].tx_in;
        if (status[i].state == NET_FREE)
            continue;
        count_resent(i);
        if (net_tls(i))
            tls_round(i);
        if (sockets[i].kind == NET_UDP)
            step_udp(i);
        else if (sockets[i].protocol && status[i].state == NET_CONNECTED)
            sockets[i].protocol->round(i);
        else if (sockets[i].protocol && sockets[i].protocol->listens && status[i].state == NET_LISTENS)
            busy |= sockets[i].protocol->listens(i);
        else
            step_tcp(i);
    }
    bt_loop();
    health.stack_left = cyw_stack_left();
    health.longest_us = LWIP_MAX(health.longest_us, cyw_time_us() - start);
    uint32_t was = cyw_lock();  // an interrupt from here on ends the sleep at once
    if (idle())
        cyw_sleep();
    cyw_unlock(was);
}
