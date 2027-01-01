// SPDX-License-Identifier: MIT
// TCP/IP next to the Wi-Fi firmware with ../tcpip in place of lwIP (net.c), see ../TIGHT.md. Received data stays in the
// packets of the firmware until the Pico has read it, and the Pico writes what it sends into the blocks of the pool.
// Packets are only noted in the interrupt of the firmware; all the rest runs in the main loop.
#include <string.h>
#include "loop.h"
#include "firmware.h"
#include "rom.h"
#include "../tcpip/tcpip.h"

_Static_assert(TIP_SOCKETS == CYW_NET_SOCKETS && TIP_BLOCK == NET_BLOCK && TIP_SENDING <= NET_TX_PLACES, "");
_Static_assert(offsetof(net_received_t, ip) == offsetof(tip_piece_t, ip) && offsetof(net_received_t, start) ==
               offsetof(tip_piece_t, start) && offsetof(net_received_t, port) == offsetof(tip_piece_t, port), "");
_Static_assert((int)NAME_WAITS == TIP_NAME_WAITS && (int)NAME_NO_ANSWER == TIP_NAME_NO_ANSWER, "");

CYW_SHARED(net_status_t, status[CYW_NET_SOCKETS]);
CYW_SHARED(net_control_t, control[CYW_NET_SOCKETS]);
CYW_SHARED(net_places_t, places[CYW_NET_SOCKETS]);
CYW_SHARED(net_address_t, address);
CYW_SHARED(net_name_t, name);
CYW_SHARED(net_health_t, health);
CYW_SHARED(volatile uint32_t, loss);  // for tests: drops this many of 256 frames in each direction

static volatile net_control_t *const pico = control;  // changes at any time

static struct {
    uint8_t kind;
    bool owned;                // the Pico has it: open, and accepted
    bool reuse;
    uint8_t listener;          // + 1, until accept()
    uint8_t backlog;
    uint32_t closes_at;
    // Places for received data: the first one that the Pico still needs, its first byte, and the next free one
    uint32_t rx_first, rx_start, rx_next;
    uint32_t rx_read;          // up to here the packets were given back
    uint32_t tx_next;
    uint32_t tx_in;            // up to here tcpip/ has the data
    uint32_t tx_sent;          // UDP: up to here it went out
    uint32_t not_wanted;       // tx_wanted of the last user of this socket
    net_datagram_t datagram;   // the next one to send. bytes 0xffff = not read yet
} sides[CYW_NET_SOCKETS];

static net_control_t seen[CYW_NET_SOCKETS];  // what the last round of the main loop worked with

enum { LINGER_MS = 20000, WAKE_US = 10000, NO_DATAGRAM = 0xffff };

static bool started, busy;
static uint32_t secret[8], random_state;

// ---- Platform of tcpip/ --------------------------------------------------------------------------

static void digest(uint32_t to[4], const uint32_t from[4]) {
    uint32_t context[26];
    CYW_ROM(ROM_MD5_INIT, (uint32_t)context);
    CYW_ROM(ROM_MD5_UPDATE, (uint32_t)context, from, 16);
    CYW_ROM(ROM_MD5_UPDATE, (uint32_t)context, secret, sizeof secret);
    CYW_ROM(ROM_MD5_FINAL, (uint32_t)to, context);
}

uint32_t net_random(void) {
    uint32_t x[4] = {++random_state, cyw_cycles(), ~0u, 0};
    digest(x, x);
    return x[0];
}

uint32_t net_hash(const uint32_t x[4]) {
    uint32_t h[4];
    digest(h, x);
    return h[0];
}

static bool unlucky(void) {  // not for secrets, and it must be fast
    static uint32_t x = 1;
    x = x * 1664525u + 1013904223u;
    return x >> 24 < loss;
}

// The interrupt only notes the packets. start.c gives us at most 20, those in this queue and those with waiting data
// together. tcpip/ holds TIP_PACKETS of them at most, so there is always room for an ACK
enum { QUEUE = 32, KEPT = 20 };
_Static_assert(TIP_PACKETS <= KEPT - 4 && QUEUE > KEPT, "");
static struct {
    uint8_t *frame;
    void *packet;
    uint32_t bytes;
} queue[QUEUE];
static volatile uint32_t queue_in, queue_out;

static bool is_ours(const uint8_t *frame) {
    uint32_t type = frame[12] << 8 | frame[13];
    return type == 0x0800 || type == 0x0806 || type == 0x86dd;
}

bool cyw_wifi_keep_packet(uint8_t *frame, uint32_t bytes, void *packet) {
    bool multicast = frame[0] & 1 && frame[0] != 0xff;
    if (!started || !is_ours(frame) || frame[12] == 0x86 || multicast || cyw_wifi_interface() || unlucky())
        return false;
    if (!packet) {
        health.no_room++;
        return false;
    }
    __typeof__(queue[0]) *q = &queue[queue_in % QUEUE];
    q->frame = frame;
    q->packet = packet;
    q->bytes = bytes;
    queue_in++;
    health.frames_in++;
    return true;
}

// What was not kept: only what is no IP goes on to the Pico, events of the firmware and keys
bool cyw_wifi_on_packet(const uint8_t *frame, uint32_t bytes) {
    return is_ours(frame);
}

void tip_packet_free(void *packet) {
    cyw_wifi_free_packet(packet);
}

static fw_packet_t *out;

uint8_t *tip_frame_new(uint32_t bytes) {
    uint32_t was = cyw_lock();
    out = fw_packet_new(((uint32_t *)FW_WL[1])[5], bytes);
    cyw_unlock(was);
    if (!out)
        health.no_send++;
    return out ? out->data : NULL;
}

bool tip_frame_send(uint32_t net) {
    uint32_t was = cyw_lock();
    bool lost = unlucky();
    int e = 0;
    if (lost)
        fw_packet_free(out);
    else
        e = fw_packet_send(FW_WL[2], out, 0);
    cyw_unlock(was);
    if (e)
        health.no_send++;
    else
        health.frames_out++;
    return !e;
}

bool tip_datagram(const tip_ends_t *e, const uint8_t *data, uint32_t bytes) {
    return tip_dhcp_in(e, data, bytes) || tip_dns_in(e, data, bytes);
}

static void use_address(const tip_lease_t *l) {
    tip_address(0, l->ip, l->mask, l->gateway);
    tip_dns_servers(l->dns);
    address = (net_address_t){l->ip, l->mask, l->gateway, l->dns[0]};
}

void tip_leased(const tip_lease_t *lease) {
    use_address(lease);
}

// ---- Sockets -------------------------------------------------------------------------------------

static int find_free(void) {
    for (int i = 0; i < CYW_NET_SOCKETS; i++)
        if (status[i].state == NET_FREE && tip.sockets[i].state == TIP_FREE && !sides[i].listener)
            return i;
    return NET_E_SOCKETS;
}

// The counts of the Pico go on from where the last user of the socket stopped; ours start there
static void claim(int i, int kind) {
    uint32_t rx = pico[i].rx_out, tx = pico[i].tx_in;
    status[i] = (net_status_t){.rx_start = rx, .rx_in = rx, .tx_out = tx};
    memset(&sides[i], 0, sizeof sides[i]);
    sides[i].kind = kind;
    sides[i].rx_start = sides[i].rx_read = rx;
    sides[i].tx_in = sides[i].tx_sent = tx;
    sides[i].not_wanted = pico[i].tx_wanted;
    sides[i].datagram.bytes = NO_DATAGRAM;
    tip.sockets[i].lent = true;
}

static void release(int i) {
    tip_forget(&tip.sockets[i]);
    sides[i].owned = false;
    sides[i].listener = 0;
    status[i].state = NET_FREE;
}

static int index_of(const tip_socket_t *s) {
    return s - tip.sockets;
}

bool tip_wants(tip_socket_t *listener) {
    int l = index_of(listener);
    uint32_t waiting = 0;
    for (int i = 0; i < CYW_NET_SOCKETS; i++)
        waiting += sides[i].listener == l + 1;
    return waiting < sides[l].backlog && find_free() >= 0;
}

tip_socket_t *tip_accepts(tip_socket_t *listener) {
    if (!tip_wants(listener))
        return NULL;
    int i = find_free();
    claim(i, NET_TCP);
    sides[i].listener = index_of(listener) + 1;
    return &tip.sockets[i];
}

static uint32_t size_of(int i, const tip_piece_t *p) {
    return sides[i].kind == NET_UDP ? p->start + p->bytes : p->bytes;
}

static void take_read(int i) {
    tip_socket_t *s = &tip.sockets[i];
    uint32_t n = pico[i].rx_out - sides[i].rx_read, bytes;
    sides[i].rx_read += n;
    if (sides[i].kind == NET_TCP && n)
        tip_read(s, n);
    else
        for (; n; tip_read_datagram(s))
            n -= size_of(i, s->rx);
    while (sides[i].rx_first != sides[i].rx_next &&
           sides[i].rx_read - sides[i].rx_start >= (bytes = net_place_bytes(places[i].rx[sides[i].rx_first % NET_RX_PLACES]))) {
        sides[i].rx_start += bytes;
        sides[i].rx_first++;
    }
}

// True = the Pico knows of everything that is there
static bool list_received(int i) {
    for (;;) {
        uint32_t at = status[i].rx_in - sides[i].rx_read;
        const tip_piece_t *p = tip.sockets[i].rx;
        for (; p && at >= size_of(i, p); p = p->next)
            at -= size_of(i, p);
        if (!p)
            return true;
        if (sides[i].rx_next - sides[i].rx_first == NET_RX_PLACES)
            return false;
        uint32_t n = size_of(i, p) - at;
        uint32_t from = sides[i].kind == NET_UDP ? (uint32_t)p : (uint32_t)tip_piece_data(p) + at;
        places[i].rx[sides[i].rx_next++ % NET_RX_PLACES] = from | n << 19;
        publish();
        status[i].rx_in += n;
    }
}

static void take_written(int i) {
    uint32_t n = pico[i].tx_in - sides[i].tx_in;
    sides[i].tx_in += n;
    if (n)
        tip_written(&tip.sockets[i], n);
}

// There is always room for a little. More of it only if the Pico has asked for that
static void list_room(int i) {
    tip_socket_t *s = &tip.sockets[i];
    uint32_t end = status[i].tx_out, wanted = pico[i].tx_wanted, want = end == sides[i].tx_in;
    if (s->end_wanted)
        return;
    if (wanted != sides[i].not_wanted && after(wanted, end) > 0)
        want = wanted - end;
    // All for a datagram at once: two sockets that each have a half would wait for each other
    if (sides[i].kind == NET_UDP && !tip_may_send(s, (want + TIP_BLOCK - 1) / TIP_BLOCK))
        want = end == sides[i].tx_in;
    for (uint8_t *b; want && (b = tip_grant(s)); want -= least(want, TIP_BLOCK)) {
        places[i].tx[sides[i].tx_next++ % NET_TX_PLACES] = (uint32_t)b | TIP_BLOCK << 19;
        publish();
        status[i].tx_out += TIP_BLOCK;
    }
}

static int error_of(const tip_socket_t *s) {
    return s->error == TIP_REFUSED ? NET_E_REFUSED : s->error == TIP_RESET ? NET_E_RESET :
           s->error == TIP_TIMEOUT ? NET_E_TIMEOUT : NET_OK;
}

static void ended(int i) {
    if (!sides[i].owned) {
        release(i);
        return;
    }
    status[i].error = error_of(&tip.sockets[i]);
    publish();
    status[i].eof = true;
    publish();
    status[i].state = NET_ENDED;
}

static void connected(int i) {
    const tip_ends_t *e = &tip.sockets[i].ends;
    status[i].local_ip = e->ip;
    status[i].local_port = e->port;
    status[i].remote_ip = e->to_ip;
    status[i].remote_port = e->to_port;
    status[i].parent = sides[i].listener;
    publish();
    status[i].state = NET_CONNECTED;
}

static void step_tcp(int i) {
    tip_socket_t *s = &tip.sockets[i];
    uint32_t state = status[i].state;
    if (state == NET_CLOSING) {
        if (s->state != TIP_FREE && cyw_time_ms() - sides[i].closes_at > LINGER_MS)
            tip_abort(s);
        if (s->state == TIP_FREE)
            release(i);
        return;
    }
    if (s->state == TIP_OPEN && (state == NET_CONNECTS || state == NET_FREE))
        connected(i);
    if (status[i].state == NET_CONNECTED || state == NET_ENDED) {
        take_read(i);
        if (state == NET_ENDED)
            return;
        if (s->state == TIP_OPEN) {
            take_written(i);
            list_room(i);
        }
        if (!list_received(i))
            return;
    }
    if (s->state == TIP_OVER)
        ended(i);
    else if (s->ended)
        status[i].eof = true;
}

static void step_udp(int i) {
    tip_socket_t *s = &tip.sockets[i];
    net_datagram_t *h = &sides[i].datagram;
    take_read(i);
    list_received(i);
    take_written(i);
    while (sides[i].tx_sent != sides[i].tx_in) {
        if (h->bytes == NO_DATAGRAM) {
            tip_copy_out(s, 0, (uint8_t *)h, sizeof *h);
            tip_sent_bytes(s, sizeof *h);
        }
        tip_sent_t e = tip_send_datagram(s, h->ip, h->port, h->bytes);
        if (e == TIP_LATER)
            break;
        if (e == TIP_NO_HOST)
            status[i].error = NET_E_ROUTE;
        status[i].local_port = s->ends.port;
        sides[i].tx_sent += net_datagram_size(h->bytes);
        h->bytes = NO_DATAGRAM;
    }
    list_room(i);
    if (status[i].state == NET_CLOSING && sides[i].tx_sent == sides[i].tx_in)
        release(i);
}

// ---- Calls of the Pico ---------------------------------------------------------------------------

static bool used(uint32_t i) {
    return i < CYW_NET_SOCKETS && sides[i].owned;
}

CYW_CALL(void, begin, const net_setup_t *setup) {
    memcpy(secret, setup->seed, sizeof secret);
    tip_start();
    memcpy(tip.nets[0].mac, setup->mac, 6);
    started = true;
}

// The Pico has joined a network or lost it. fixed->ip 0 = ask DHCP
CYW_CALL(int, link, bool up, const net_address_t *fixed) {
    tip.now = cyw_time_ms();
    tip_dhcp_stop();
    use_address(&(tip_lease_t){0});
    if (up && fixed->ip)
        use_address(&(tip_lease_t){fixed->ip, fixed->mask, fixed->gateway, {fixed->dns}});
    else if (up)
        tip_dhcp_start("cyw43-fun");
    return NET_OK;
}

CYW_CALL(int, open, uint32_t kind) {
    int i = find_free();
    if (i < 0)
        return i;
    claim(i, kind);
    if (kind == NET_UDP)
        tip_reserve(&tip.sockets[i], 0, 0, true, false);
    sides[i].owned = true;
    status[i].state = NET_OPEN;
    return i;
}

CYW_CALL(int, bind, uint32_t i, uint32_t ip, uint32_t port) {
    if (!used(i) || status[i].state != NET_OPEN)
        return NET_E_STATE;
    if (status[i].local_port)
        return NET_E_ARGUMENT;
    if (ip && ip != tip.nets[0].ip)
        return NET_E_ARGUMENT;
    if (!tip_reserve(&tip.sockets[i], ip, port, sides[i].kind == NET_UDP, sides[i].reuse))
        return NET_E_IN_USE;
    status[i].local_ip = ip;
    status[i].local_port = tip.sockets[i].ends.port;
    return NET_OK;
}

CYW_CALL(int, listen, uint32_t i, uint32_t backlog) {
    if (!used(i) || sides[i].kind != NET_TCP || status[i].state != NET_OPEN)
        return NET_E_STATE;
    if (!status[i].local_port)
        tip_reserve(&tip.sockets[i], 0, 0, false, false);
    status[i].local_port = tip.sockets[i].ends.port;
    sides[i].backlog = least(backlog, 255);
    tip_listen(&tip.sockets[i]);
    status[i].state = NET_LISTENS;
    return NET_OK;
}

// UDP: only sets the other side. TCP: status tells how it ends
CYW_CALL(int, connect, uint32_t i, uint32_t ip, uint32_t port) {
    if (!used(i) || status[i].state != NET_OPEN)
        return NET_E_STATE;
    tip_socket_t *s = &tip.sockets[i];
    tip.now = cyw_time_ms();
    if (sides[i].kind == NET_UDP) {
        s->ends.to_ip = ip;
        s->ends.to_port = port;
        status[i].remote_ip = ip;
        status[i].remote_port = port;
        status[i].local_port = s->ends.port;
        return NET_OK;
    }
    if (!status[i].local_port)
        tip_reserve(s, 0, 0, false, false);
    status[i].local_port = s->ends.port;
    if (!tip_connect(s, ip, port))
        return NET_E_ROUTE;
    status[i].state = NET_CONNECTS;
    return NET_OK;
}

// accept(): the Pico has found socket i with a parent, and has set its rx_out to rx_start
CYW_CALL(int, take, uint32_t i) {
    if (i >= CYW_NET_SOCKETS || status[i].state == NET_FREE || !status[i].parent)  // free: it was reset just now
        return NET_E_STATE;
    status[i].parent = 0;
    sides[i].listener = 0;
    sides[i].owned = true;
    return NET_OK;
}

CYW_CALL(int, option, uint32_t i, uint32_t what, bool on) {
    if (!used(i))
        return NET_E_STATE;
    tip_socket_t *s = &tip.sockets[i];
    if (what == NET_NODELAY && (sides[i].kind != NET_TCP || status[i].state == NET_LISTENS))
        return NET_E_ARGUMENT;
    if (what == NET_REUSE)
        sides[i].reuse = on;
    else if (what == NET_NODELAY)
        s->nodelay = on;
    else if (what == NET_KEEPALIVE)
        s->keepalive = on;
    return NET_OK;  // the Pico looks at NET_BROADCAST
}

CYW_CALL(int, end, uint32_t i) {  // shutdown() of the sending side
    if (!used(i) || sides[i].kind != NET_TCP || status[i].state != NET_CONNECTED)
        return NET_E_STATE;
    take_written(i);
    tip_end(&tip.sockets[i]);
    return NET_OK;
}

CYW_CALL(int, close, uint32_t i) {
    if (!used(i))
        return NET_E_STATE;
    tip_socket_t *s = &tip.sockets[i];
    sides[i].owned = false;
    sides[i].closes_at = cyw_time_ms();
    if (status[i].state == NET_LISTENS)
        for (int k = 0; k < CYW_NET_SOCKETS; k++)
            if (sides[k].listener == i + 1) {
                tip_abort(&tip.sockets[k]);
                release(k);
            }
    if (sides[i].kind == NET_UDP || (status[i].state == NET_CONNECTED && s->state == TIP_OPEN)) {
        take_read(i);
        take_written(i);
        status[i].state = NET_CLOSING;  // the step functions go on
        if (sides[i].kind == NET_TCP)
            tip_close(s);
    } else {
        tip_abort(s);
        release(i);
    }
    return NET_OK;
}

// A server does not answer a name with an empty part or one longer than 63, and the Pico would wait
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

static void tell_name(void) {
    uint32_t ip, state = tip_dns_answer(&ip);
    if (name.state != NAME_WAITS || state == NAME_WAITS)
        return;
    name.ip = ip;
    publish();
    name.state = state;
}

CYW_CALL(int, resolve, const char text[CYW_NET_NAME]) {
    if (!valid_name(text)) {
        name.state = NAME_UNKNOWN;
        return NET_OK;
    }
    tip.now = cyw_time_ms();
    tip_dns_ask(text);
    name.state = NAME_WAITS;
    tell_name();
    return NET_OK;
}

// ---- Main loop -----------------------------------------------------------------------------------

static void wake(void) {}  // the timer only ends cyw_sleep()

void cyw_setup(void) {
    cyw_timer(WAKE_US, wake);
}

static bool idle(void) {
    if (busy || queue_in != queue_out || CYW_BOX->seq != CYW_BOX->done)
        return false;
    for (int i = 0; i < CYW_NET_SOCKETS; i++)
        if (status[i].state != NET_FREE && (pico[i].rx_out != seen[i].rx_out || pico[i].tx_in != seen[i].tx_in ||
                                            pico[i].tx_wanted != seen[i].tx_wanted))
            return false;
    return true;
}

static void work(void) {
    tip.now = cyw_time_ms();
    while (queue_in != queue_out) {
        __typeof__(queue[0]) q = queue[queue_out % QUEUE];
        queue_out++;
        if (!tip_input(0, q.frame, q.bytes, 0, q.packet))
            tip_packet_free(q.packet);
    }
    tip_dhcp_round();
    tip_dns_round();
    tell_name();
    for (int i = 0; i < CYW_NET_SOCKETS; i++) {
        seen[i] = pico[i];
        if (status[i].state == NET_FREE && !sides[i].listener)
            continue;
        if (sides[i].kind == NET_UDP)
            step_udp(i);
        else
            step_tcp(i);
    }
    tip_round();
    health.tcp_timeouts = tip.timeouts;
    health.tcp_fast = tip.fast;
}

void cyw_loop(void) {
    uint32_t start = cyw_time_us();
    if (started)
        work();
    busy = key_round();
    health.stack_left = cyw_stack_left();
    health.longest_us = most(health.longest_us, cyw_time_us() - start);
    uint32_t was = cyw_lock();  // an interrupt from here on ends the sleep at once
    if (idle())
        cyw_sleep();
    cyw_unlock(was);
}
