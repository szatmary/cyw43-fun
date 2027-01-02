// SPDX-License-Identifier: MIT
// TCP/IP next to the Wi-Fi firmware with ../ip in place of lwIP (../lwip/net.c), see docs/tcpip.md. Received data stays in the
// packets of the radio until the Pico has read it, and the Pico writes what it sends into the blocks of the pool. All of it
// runs in the main loop.
#include <string.h>
#include "loop.h"
#include "link.h"
#include "ping.h"
#include "rom.h"
#include "../base/side.h"
#include "../ip/tcpip.h"
#if CYW_NET_BARE
#include "../wifi/join.h"
#endif
#if CYW_NET_AP
#include "../wifi/ap.h"
#include "../../addons/ap/chip/ap_tight.h"
#endif
#include "clock.h"
#ifdef CYW_NET_TLS
#include "tls_tight.h"
#include "tls_work.h"
enum { TIME_ALWAYS = true };  // certificates need it
#else
enum { TIME_ALWAYS = false };
#endif
#if CYW_NET_BLUETOOTH
#include "../../addons/bluetooth/chip/bt.h"
CYW_HCI_BUFFER(bt_hci);  // no firmware of the vendor is there to have one
#else  // as if it never had anything to do
static void bt_loop(void) {}
static bool bt_idle(void) { return true; }
#endif

_Static_assert(TIP_SOCKETS == CYW_NET_SOCKETS && TIP_SENDING <= NET_TX_PLACES, "");
_Static_assert(offsetof(net_received_t, ip) == offsetof(tip_piece_t, ip) && offsetof(net_received_t, start) ==
               offsetof(tip_piece_t, start) && offsetof(net_received_t, port) == offsetof(tip_piece_t, port), "");
_Static_assert((int)NAME_WAITS == TIP_NAME_WAITS && (int)NAME_NO_ANSWER == TIP_NAME_NO_ANSWER, "");
_Static_assert((int)NET_ECHO_WAITS == TIP_ECHO_WAITS && (int)NET_ECHO_NO_HOST == TIP_ECHO_NO_HOST, "");

CYW_SHARED(net_status_t, status[CYW_NET_SOCKETS]);
CYW_SHARED(net_control_t, control[CYW_NET_SOCKETS]);
CYW_SHARED(net_places_t, places[CYW_NET_SOCKETS]);
CYW_SHARED(net_address_t, address);
CYW_SHARED(net_name_t, name);
CYW_SHARED(net_echo_t, echo);
CYW_SHARED(net_health_t, health);
CYW_SHARED(volatile uint32_t, loss);  // for tests: drops this many of 256 frames in each direction

static volatile net_control_t *const pico = control;  // changes at any time

static struct {
    uint8_t kind;
    bool owned;                // the Pico has it: open, and accepted
    bool reuse;
    uint8_t listener;          // + 1, until accept()
    uint32_t came;             // for the order of accept()
    uint8_t backlog;
    uint32_t closes_at;
    uint32_t spare_since;
    // Places for received data: the first one that the Pico still needs, its first byte, and the next free one
    uint32_t rx_first, rx_start, rx_next;
    uint32_t rx_read;          // up to here the packets were given back
    uint32_t tx_next;
    uint32_t tx_in;            // up to here tcpip/ has the data
    uint32_t tx_sent;          // UDP: up to here it went out
    uint32_t not_wanted;       // tx_wanted of the last user of this socket
#ifdef CYW_NET_TLS
    net_tls_t *tls;            // NULL = without
#endif
    bool goodbye;              // that of TLS or MQTT is on its way, and nothing follows it
    uint16_t after_goodbye;    // bytes received since then
    int16_t error;             // NET_E_..., if it is none of tcpip/
#ifdef CYW_NET_MQTT
    net_ping_t ping;
    uint32_t heard;            // rcv_nxt of the last round
#endif
    net_datagram_t datagram;   // the next one to send. bytes 0xffff = not read yet
} sides[CYW_NET_SOCKETS];

static net_control_t seen[CYW_NET_SOCKETS];  // what the last round of the main loop worked with

enum {
    LINGER_MS = 20000,
    YOUNG_MS = 1500,  // the first request of a new connection should be here by then
    SERVED_MS = 200,  // and the next one of a client that goes on at once
    WAKE_US = 10000,
    NO_DATAGRAM = 0xffff,
};

static bool started, busy;
static bool more;  // this round has left work for the next one
static uint32_t secret[8], random_state;

// ---- Platform of tcpip/ --------------------------------------------------------------------------

static void digest(uint32_t to[4], const uint32_t from[4]) {
    uint32_t context[26];
    CYW_ROM(ROM_MD5_INIT, (uintptr_t)context);
    CYW_ROM(ROM_MD5_UPDATE, (uintptr_t)context, from, 16);
    CYW_ROM(ROM_MD5_UPDATE, (uintptr_t)context, secret, sizeof secret);
    CYW_ROM(ROM_MD5_FINAL, (uintptr_t)to, context);
}

uint32_t net_random(void) {
    uint32_t x[4] = {++random_state, cyw_cycles(), ~0u, 0};
    digest(x, x);
    return x[0];
}

uint32_t tip_us(void) {
    return cyw_time_us();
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

static bool is_multicast(const uint8_t *frame) {
    return frame[0] & 1 && frame[0] != 0xff;
}

bool net_input(uint8_t *frame, uint32_t bytes, uint32_t room, void *packet) {
    if (!started || is_multicast(frame) || unlucky())
        return false;
    health.frames_in++;
    return tip_input(0, frame, bytes, room, packet);
}

#if TIP_LENT
void tip_packet_free(void *packet) {
    link_free(packet);
}
#endif

uint32_t tip_lock(void) {
    return cyw_lock();
}

void tip_unlock(uint32_t was) {
    cyw_unlock(was);
}

static uint32_t no_send;

uint8_t *tip_frame_new(uint32_t bytes) {
    uint8_t *frame = link_frame(bytes);
    no_send += !frame;
    return frame;
}

bool tip_frame_send(uint32_t net) {
    bool sent = link_send();
    if (sent)
        health.frames_out++;
    else
        no_send++;
    return sent;
}

bool tip_frame_back(uint32_t net, uint8_t *frame, uint32_t bytes) {
    bool sent = link_back(frame, bytes);
    health.frames_out += sent;
    return sent;
}

bool tip_datagram(const tip_ends_t *e, const tip_in_t *in) {
#if CYW_NET_AP
    if (ap_net_in(e, in))
        return true;
#endif
    return tip_time_in(e, in->data, in->bytes) || tip_dhcp_in(e, in->data, in->bytes) || tip_dns_in(e, in->data, in->bytes);
}

// ---- The time of day -----------------------------------------------------------------------------

static struct {
    bool wanted;              // by TLS, or by a program that has asked for the time or named a server
    bool first_of_network;    // the server that DHCP names comes first
    uint32_t ip, of_network;  // of a server to ask first, 0 = none
    char name[CYW_NET_NAME];  // "" = CYW_NET_TIME_SERVER
} time_from = {.wanted = TIME_ALWAYS};

static void ask_time(void) {
    uint32_t ip = time_from.first_of_network && time_from.of_network ? time_from.of_network : time_from.ip;
    if (time_from.wanted && address.ip)
        tip_time_ask(*time_from.name ? time_from.name : CYW_NET_TIME_SERVER, ip);
    else
        tip_time_stop();
}

uint32_t tip_time_is(uint32_t seconds, uint32_t ms, uint32_t way_ms) {
    return clock_set_exact(seconds, ms, (way_ms + 1) / 2);
}

void tip_time_waits(bool on) {
    link_awake(on);
}

static void use_address(const tip_lease_t *l) {
    tip_address(0, l->ip, l->mask, l->gateway);
    tip_dns_servers(l->dns);
    address = (net_address_t){l->ip, l->mask, l->gateway, l->dns[0]};
    time_from.of_network = l->time;
    ask_time();
}

void tip_leased(const tip_lease_t *lease) {
    use_address(lease);
}

// ---- Sockets -------------------------------------------------------------------------------------

static uint32_t place(const uint8_t *data, uint32_t bytes) {  // for net_places_t
    return CYW_WIFI_ADDRESS(data) | bytes << 19;
}

static bool is_free(int i) {
    return status[i].state == NET_FREE && tip.sockets[i].state == TIP_FREE && !sides[i].listener;
}

// How long nobody has used a connection that may go if somebody else needs its socket. 0 = it must stay
static uint32_t spare_ms(int i) {
    const tip_socket_t *s = &tip.sockets[i];
    bool spare = sides[i].owned && pico[i].spare && s->una == s->ready && !s->rx && status[i].rx_in == pico[i].rx_out;
    return spare ? tip.now - sides[i].spare_since + 1 : 0;
}

// A connection is not given up before its next request can arrive
static bool may_go(int i) {
    return spare_ms(i) > (status[i].rx_in == status[i].rx_start ? YOUNG_MS : SERVED_MS);
}

// For so many more clients
static uint32_t rooms(void) {
    uint32_t n = 0;
    for (int i = 0; i < CYW_NET_SOCKETS; i++)
        n += is_free(i) || may_go(i);
    return n;
}

static void release(int i) {
    tip_forget(&tip.sockets[i]);
#ifdef CYW_NET_TLS
    if (sides[i].tls)
        tls_close(sides[i].tls);
    sides[i].tls = NULL;
#endif
    sides[i].owned = false;
    sides[i].listener = 0;
    status[i].state = NET_FREE;
}

static int find_free(bool for_client) {
    int spare = NET_E_SOCKETS;
    uint32_t longest = 0;
    for (int i = 0; i < CYW_NET_SOCKETS; i++) {
        if (is_free(i))
            return i;
        uint32_t ms = spare_ms(i);
        if (ms > longest && (!for_client || may_go(i))) {
            longest = ms;
            spare = i;
        }
    }
    if (spare >= 0) {
        if (!tip_line_up(&tip.sockets[spare]))
            tip_abort(&tip.sockets[spare]);
        release(spare);
    }
    return spare;
}

// The counts of the Pico go on from where the last user of the socket stopped; ours start there
static void claim(int i, int kind) {
    uint32_t rx = pico[i].rx_out, tx = pico[i].tx_in;
    status[i] = (net_status_t){.rx_start = rx, .rx_in = rx, .tx_out = tx};
    memset(&sides[i], 0, sizeof sides[i]);
    sides[i].kind = kind;
    sides[i].spare_since = tip.now;  // `spare` may still be that of its last user
    sides[i].rx_start = sides[i].rx_read = rx;
    sides[i].tx_in = sides[i].tx_sent = tx;
    sides[i].not_wanted = pico[i].tx_wanted;
    sides[i].datagram.bytes = NO_DATAGRAM;
    tip.sockets[i].lent = true;
}

static int index_of(const tip_socket_t *s) {
    return s - tip.sockets;
}

uint32_t tip_wants(const tip_socket_t *listener) {
    int l = index_of(listener);
    uint32_t waiting = 0;
    for (int i = 0; i < CYW_NET_SOCKETS; i++)
        waiting += sides[i].listener == l + 1;
    return waiting < sides[l].backlog ? least(sides[l].backlog - waiting, rooms()) : 0;
}

tip_socket_t *tip_accepts(tip_socket_t *listener) {
    if (!tip_wants(listener))
        return NULL;
    int i = find_free(true);
    claim(i, NET_TCP);
    static uint32_t came;
    sides[i].listener = index_of(listener) + 1;
    sides[i].came = came++;
    return &tip.sockets[i];
}

static void fail(int i, int error) {
    sides[i].error = error;
    if (sides[i].kind == NET_TCP)
        tip_break(&tip.sockets[i]);
}

// The Pico writes its counts into memory that we share. A wrong one ends this socket and not the chip
static bool right_count(int i, uint32_t n, uint32_t most) {
    if (n > most)
        fail(i, NET_E_ARGUMENT);
    return n <= most;
}

// With a ping the Pico has said that it may close before it has all answers. They are no reason for a reset, which could
// destroy its last words
static bool swallows(int i) {
#ifdef CYW_NET_MQTT
    return sides[i].ping.every_ms;
#else
    return false;
#endif
}

// ---- TLS -----------------------------------------------------------------------------------------

#ifdef CYW_NET_TLS
enum { HAS_TLS = 1 };

static net_tls_t *tls_of(int i) {
    return sides[i].tls;
}

static bool list_text(int i) {  // as list_received()
    for (uint32_t start = cyw_time_us();;) {
        uint8_t *text;
        uint32_t n;
        if (sides[i].rx_next - sides[i].rx_first == NET_RX_PLACES)
            return false;
        if (cyw_time_us() - start > SIDE_SLICE_US) {
            more = true;
            return false;
        }
        switch (tls_take(sides[i].tls, &tip.sockets[i], sides[i].rx_next, &text, &n)) {
        case TLS_PLACE:
            places[i].rx[sides[i].rx_next++ % NET_RX_PLACES] = place(text, n);
            publish();
            status[i].rx_in += n;
            break;
        case TLS_PACKET: break;
        case TLS_NOTHING: return true;
        }
    }
}

// True = it is ready. The handshake may have left a block that is not full: the Pico goes on there
static bool shaken(int i) {
    tip_socket_t *s = &tip.sockets[i];
    int e = tls_shake(sides[i].tls, s);
    more |= tls_busy(sides[i].tls);
    if (!e && s->ended && !s->rx)
        e = NET_E_RESET;
    if (e < 0)
        fail(i, e);
    if (e <= 0)
        return false;
    uint32_t n = 1;
    uint8_t *room = tip_space(s, &n);
    if (room)
        places[i].tx[sides[i].tx_next++ % NET_TX_PLACES] = place(room, n);
    status[i].tx_out += n;
    status[i].head_bytes = tls_head(sides[i].tls);
    return true;
}

// After all that was received is listed. Without a goodbye somebody else may have cut the connection
static void look_for_end(int i) {
    const tip_socket_t *s = &tip.sockets[i];
    bool over = s->ended || (s->state == TIP_OVER && s->error == TIP_OK);
    int e = tls_error(sides[i].tls);
    if (tls_peer_goodbye(sides[i].tls))
        status[i].eof = true;
    else if (!sides[i].error && (e || over))
        fail(i, e ? e : NET_E_RESET);
    status[i].starves = tls_starves(sides[i].tls, s);
}

// The Pico has closed it. The rest goes out, then our goodbye, and then another connection can have the keys' place
static void take_written(int i);

static void close_tls(int i) {
    tip_socket_t *s = &tip.sockets[i];
    uint8_t *text;
    uint32_t n;
    if (!swallows(i) && tls_take(sides[i].tls, s, 0, &text, &n) == TLS_PACKET) {
        more = true;
        return;
    }
    bool unread = sides[i].rx_first != sides[i].rx_next;
    tls_read_all(sides[i].tls, s);
    if (((unread || s->rx) && !swallows(i)) || tls_error(sides[i].tls)) {  // nobody will read it, and the other side has to know that
        tip_abort(s);
        return;
    }
    take_written(i);
    if (s->state != TIP_OPEN)
        return;
    // At once after the last record: the next connection of the Pico may already ask for the keys' place
    if (sides[i].tx_in == pico[i].tx_in && tls_goodbye(sides[i].tls, s)) {
        tip_end(s);
        tls_close(sides[i].tls);
        sides[i].tls = NULL;
        sides[i].goodbye = true;
    }
}

#else
enum { HAS_TLS = 0 };
typedef struct net_tls net_tls_t;
static net_tls_t *tls_of(int i) { return NULL; }  // so the calls of the functions below go away
bool list_text(int i);
bool shaken(int i);
void look_for_end(int i);
void close_tls(int i);
uint32_t tls_written(net_tls_t *l, tip_socket_t *s, uint32_t bytes);
bool tls_ping(net_tls_t *l, tip_socket_t *s, uint16_t text);
void tls_read(net_tls_t *l, tip_socket_t *s, uint32_t place);
void tls_read_all(net_tls_t *l, tip_socket_t *s);
#endif

// ---- Pings ---------------------------------------------------------------------------------------

#ifdef CYW_NET_MQTT
static void step_ping(int i) {
    tip_socket_t *s = &tip.sockets[i];
    net_ping_t *p = &sides[i].ping;
    p->heard = s->rcv_nxt != sides[i].heard;
    sides[i].heard = s->rcv_nxt;
    p->left = s->inserted;
    if (!ping_round(p, after(s->rcv_adv, s->rcv_nxt) < TIP_MSS, tip.now))
        fail(i, NET_E_TIMEOUT);
    else if (ping_due(p) && pico[i].whole == sides[i].tx_in &&
             (tls_of(i) ? tls_ping(tls_of(i), s, p->bytes) : tip_insert(s, &p->bytes, sizeof p->bytes)))
        ping_sent(p, 0);
}

static void ping_data_sent(int i) {
    sides[i].ping.sent = true;
}
#else
static void step_ping(int i) {}
static void ping_data_sent(int i) {}
#endif

// ---- Between the Pico and tcpip/ -----------------------------------------------------------------

static uint32_t size_of(int i, const tip_piece_t *p) {
    return sides[i].kind == NET_UDP ? p->start + p->bytes : p->bytes;
}

static void take_read(int i) {
    tip_socket_t *s = &tip.sockets[i];
    uint32_t n = pico[i].rx_out - sides[i].rx_read, bytes;
    if (!right_count(i, n, status[i].rx_in - sides[i].rx_read))
        return;
    sides[i].rx_read += n;
    if (sides[i].kind == NET_TCP && n && !tls_of(i))
        tip_read(s, n);
    else if (sides[i].kind == NET_UDP)
        for (; n && right_count(i, size_of(i, s->rx), n); tip_read_datagram(s))
            n -= size_of(i, s->rx);
    while (sides[i].rx_first != sides[i].rx_next &&
           sides[i].rx_read - sides[i].rx_start >= (bytes = net_place_bytes(places[i].rx[sides[i].rx_first % NET_RX_PLACES]))) {
        sides[i].rx_start += bytes;
        if (tls_of(i))
            tls_read(tls_of(i), s, sides[i].rx_first);
        sides[i].rx_first++;
    }
    if (tls_of(i) && sides[i].rx_first == sides[i].rx_next)
        tls_read_all(tls_of(i), s);
}

// True = the Pico knows of everything that is there
static bool list_received(int i) {
    if (tls_of(i))
        return list_text(i);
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
        const uint8_t *from = sides[i].kind == NET_UDP ? (const uint8_t *)p : tip_piece_data(p) + at;
        places[i].rx[sides[i].rx_next++ % NET_RX_PLACES] = place(from, n);
        publish();
        status[i].rx_in += n;
    }
}

static void take_written(int i) {
    uint32_t n = pico[i].tx_in - sides[i].tx_in;
    if (!n || !right_count(i, n, status[i].tx_out - sides[i].tx_in))
        return;
    ping_data_sent(i);
    if (tls_of(i)) {  // one record, then the others get a turn
        uint32_t record = tls_written(tls_of(i), &tip.sockets[i], n);
        if (!record)
            fail(i, NET_E_ARGUMENT);
        sides[i].tx_in += record;
        more |= record < n;
        return;
    }
    sides[i].tx_in += n;
    tip_written(&tip.sockets[i], n);
}

// There is always room for a little, with TLS for a record. More of it only if the Pico has asked for that
static void list_room(int i) {
    tip_socket_t *s = &tip.sockets[i];
    uint32_t end = status[i].tx_out, wanted = pico[i].tx_wanted;
    uint32_t want = end - sides[i].tx_in <= (tls_of(i) ? NET_TLS_AROUND : 0);
    if (s->end_wanted)
        return;
    if (wanted != sides[i].not_wanted && after(wanted, end) > 0)
        want = wanted - end;
    // Who is sending gets a whole packet: with TLS, what is written into a part becomes a record of its own
    if (want && tls_of(i) && s->una != s->ready)
        want = most(want, TIP_PART + 1);
    // All for a datagram at once: two sockets that each have a half would wait for each other
    if (sides[i].kind == NET_UDP && !tip_may_send(s, want))
        want = end == sides[i].tx_in;
    uint32_t n;
    for (uint8_t *b; want && (b = tip_grant(s, want, &n)); want -= least(want, n)) {
        places[i].tx[sides[i].tx_next++ % NET_TX_PLACES] = place(b, n);
        publish();
        status[i].tx_out += n;
    }
}

// The Pico is still writing, and a segment that is not full waits for the rest. But not without room for the rest: that may
// only come when this one is acknowledged
static void mark_more(int i) {
    uint32_t around = tls_of(i) ? NET_TLS_AROUND : 0;
    tip.sockets[i].more = pico[i].tx_end != (uint16_t)sides[i].tx_in && status[i].tx_out - sides[i].tx_in > around;
}

static int error_of(const tip_socket_t *s) {
    return s->error == TIP_REFUSED ? NET_E_REFUSED : s->error == TIP_RESET ? NET_E_RESET :
           s->error == TIP_TIMEOUT ? NET_E_TIMEOUT : NET_OK;
}

// The other side answers our goodbye with its own, which we cannot read any more. Everything longer is data for
// nobody
static void after_goodbye(int i) {
    tip_socket_t *s = &tip.sockets[i];
    while (s->rx && (swallows(i) || sides[i].after_goodbye + s->rx->bytes <= NET_TLS_AROUND + 2)) {
        sides[i].after_goodbye += s->rx->bytes;
        tip_read(s, s->rx->bytes);
    }
    if (s->rx || s->ended)
        tip_close(s);
}

static void ended(int i) {
    if (!sides[i].owned) {
        release(i);
        return;
    }
    status[i].error = sides[i].error ? sides[i].error : error_of(&tip.sockets[i]);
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
    status[i].parent = sides[i].listener ? NET_PARENT(sides[i].listener - 1, sides[i].came) : 0;
    publish();
    status[i].state = NET_CONNECTED;
}

static void step_tcp(int i) {
    tip_socket_t *s = &tip.sockets[i];
    uint32_t state = status[i].state;
    if (state == NET_LISTENS) {
        status[i].lost = tip_waiting(s);
        return;
    }
    if (state == NET_CLOSING) {
        if (s->state != TIP_FREE && cyw_time_ms() - sides[i].closes_at > LINGER_MS)
            tip_abort(s);
        if (s->state == TIP_OPEN && tls_of(i))
            close_tls(i);
        else if (s->state == TIP_OPEN && sides[i].goodbye && !s->closed)
            after_goodbye(i);
        if (s->state == TIP_FREE || s->state == TIP_OVER)
            release(i);
        return;
    }
    if (s->state == TIP_OPEN && (state == NET_CONNECTS || state == NET_FREE) && (!tls_of(i) || shaken(i)))
        connected(i);
    if (status[i].state == NET_CONNECTED || state == NET_ENDED) {
        take_read(i);
        if (state == NET_ENDED)
            return;
        if (s->state == TIP_OPEN)
            take_written(i);
        if (s->state == TIP_OPEN) {
            list_room(i);
            mark_more(i);
            step_ping(i);
        }
        if (!list_received(i))
            return;
        if (tls_of(i))
            look_for_end(i);
    }
    if (s->state == TIP_OVER)
        ended(i);
    else if (s->ended && !tls_of(i))
        status[i].eof = true;
}

static void step_udp(int i) {
    tip_socket_t *s = &tip.sockets[i];
    net_datagram_t *h = &sides[i].datagram;
    if (status[i].state == NET_ENDED)
        return;
    take_read(i);
    list_received(i);
    take_written(i);
    while (!sides[i].error && sides[i].tx_sent != sides[i].tx_in) {
        uint32_t there = sides[i].tx_in - sides[i].tx_sent;
        if (h->bytes == NO_DATAGRAM) {
            if (!right_count(i, sizeof *h, there))
                break;
            tip_copy_out(s, 0, (uint8_t *)h, sizeof *h);
            tip_sent_bytes(s, sizeof *h);
        }
        if (!right_count(i, h->bytes, CYW_NET_DATAGRAM) || !right_count(i, net_datagram_size(h->bytes), there))
            break;
        tip_sent_t e = tip_send_datagram(s, h->ip, h->port, h->bytes);
        if (e == TIP_LATER)
            break;
        if (e == TIP_NO_HOST)
            status[i].error = NET_E_ROUTE;
        status[i].local_port = s->ends.port;
        sides[i].tx_sent += net_datagram_size(h->bytes);
        h->bytes = NO_DATAGRAM;
    }
    if (sides[i].error) {
        ended(i);
        return;
    }
    list_room(i);
    if (status[i].state == NET_CLOSING && sides[i].tx_sent == sides[i].tx_in)
        release(i);
}

// ---- Calls of the Pico ---------------------------------------------------------------------------

static bool used(uint32_t i) {
    return i < CYW_NET_SOCKETS && sides[i].owned;
}

#if TIP_LENT
#ifndef CYW_NET_BLOCKS
#define CYW_NET_BLOCKS 14
#endif
static void start_pool(void) {
    static tip_block_t blocks[CYW_NET_BLOCKS];
    tip_start(blocks, CYW_NET_BLOCKS);
}
#else
#ifndef CYW_NET_BLOCKS
#define CYW_NET_BLOCKS UINT32_MAX
#endif
// All memory that the program leaves, and CYW_NET_BLOCKS at most
static void start_pool(void) {
    static CYW_REST tip_block_t fewest[TIP_BLOCKS_LEAST];
    uint32_t bytes;
    tip_block_t *blocks = cyw_rest(&bytes);
    tip_start(blocks, least(bytes / sizeof *blocks, CYW_NET_BLOCKS));
}
#endif
_Static_assert(CYW_NET_BLOCKS >= TIP_BLOCKS_LEAST, "CYW_NET_BLOCKS: each socket needs its share, and there must be one more");

CYW_CALL(void, begin, const net_setup_t *setup) {
    memcpy(secret, setup->seed, sizeof secret);
    start_pool();
    memcpy(tip.nets[0].mac, setup->mac, 6);
    started = true;
}

static net_address_t fixed;  // ip 0 = ask DHCP

#if CYW_NET_AP
void net_serve(uint32_t ip, uint32_t mask) {
    tip_dhcp_stop();
    use_address(&(tip_lease_t){ip, mask});
}
#endif

int net_link(bool up) {
    tip.now = cyw_time_ms();
    tip_dhcp_stop();
    use_address(&(tip_lease_t){0});
    if (up && fixed.ip)
        use_address(&(tip_lease_t){fixed.ip, fixed.mask, fixed.gateway, {fixed.dns}});
    else if (up)
        tip_dhcp_start("cyw43-fun");
    return NET_OK;
}

// The Pico has joined a network or lost it, or changes the fixed address. address->ip 0 = ask DHCP
CYW_CALL(int, link, bool up, const net_address_t *address) {
    fixed = *address;
#if CYW_NET_AP
    if (ap_on())
        return NET_OK;  // that address is for the networks of others
#endif
#if CYW_NET_BARE
    up = join_up();  // the chip knows it first
#endif
    return net_link(up);
}

CYW_CALL(int, open, uint32_t kind) {
    if (kind != NET_TCP && kind != NET_UDP)
        return NET_E_UNSUPPORTED;
    int i = find_free(false);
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
    if (tls_of(i))
        return NET_E_UNSUPPORTED;
    if (!status[i].local_port)
        tip_reserve(&tip.sockets[i], 0, 0, false, false);
    status[i].local_port = tip.sockets[i].ends.port;
    sides[i].backlog = least(backlog, 255);
    tip_listen(&tip.sockets[i]);
    status[i].state = NET_LISTENS;
    return NET_OK;
}

static int start_connect(int i, uint32_t ip, uint32_t port) {
    tip_socket_t *s = &tip.sockets[i];
    tip.now = cyw_time_ms();
    if (!status[i].local_port)
        tip_reserve(s, 0, 0, false, false);
    status[i].local_port = s->ends.port;
    if (!tip_connect(s, ip, port))
        return NET_E_ROUTE;
    status[i].state = NET_CONNECTS;
    return NET_OK;
}

// UDP: only sets the other side. TCP: status tells how it ends
CYW_CALL(int, connect, uint32_t i, uint32_t ip, uint32_t port) {
    if (!used(i) || status[i].state != NET_OPEN)
        return NET_E_STATE;
    if (sides[i].kind == NET_UDP) {
        tip_socket_t *s = &tip.sockets[i];
        s->ends.to_ip = ip;
        s->ends.to_port = port;
        status[i].remote_ip = ip;
        status[i].remote_port = port;
        status[i].local_port = s->ends.port;
        return NET_OK;
    }
    return start_connect(i, ip, port);
}

#ifdef CYW_NET_MQTT
// A new connection for a socket whose last one has ended, with the same name for TLS. What the Pico has not read is lost
CYW_CALL(int, again, uint32_t i, uint32_t ip, uint32_t port) {
    if (!used(i) || status[i].state != NET_ENDED)
        return NET_E_STATE;
#ifdef CYW_NET_TLS
    net_tls_t *tls = sides[i].tls;
#endif
    tip_forget(&tip.sockets[i]);
    claim(i, NET_TCP);
    sides[i].owned = true;
#ifdef CYW_NET_TLS
    if (tls)
        tls_again(tls);
    sides[i].tls = tls;
#endif
    int e = start_connect(i, ip, port);
    if (e != NET_OK) {
        sides[i].error = e;
        ended(i);  // so that it can be tried again
    }
    return e;
}

// While the connection lasts: sends these bytes when nothing was sent for every_ms, or nothing came. Ends the connection
// when nothing comes for reply_ms after that
CYW_CALL(int, ping, uint32_t i, uint32_t every_ms, uint32_t reply_ms, uint32_t bytes) {
    if (!used(i) || sides[i].kind != NET_TCP || status[i].state != NET_CONNECTED)
        return NET_E_STATE;
    tip.now = cyw_time_ms();
    sides[i].heard = tip.sockets[i].rcv_nxt;
    ping_start(&sides[i].ping, every_ms, reply_ms, bytes, tip.now);
    return NET_OK;
}
#endif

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
    if (tls_of(i))
        return NET_E_UNSUPPORTED;  // TLS 1.2 can only end both directions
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
    bool udp = sides[i].kind == NET_UDP;
    if (status[i].state == NET_ENDED || (!udp && (status[i].state != NET_CONNECTED || s->state != TIP_OPEN))) {
        tip_abort(s);
        release(i);
        return NET_OK;
    }
    take_read(i);
    status[i].state = NET_CLOSING;  // the step functions go on
    if (tls_of(i))
        close_tls(i);
    else {
        take_written(i);
        if (!udp && swallows(i)) {
            tip_end(s);
            sides[i].goodbye = true;
        } else if (!udp)
            tip_close(s);
    }
    if (!udp && (s->state == TIP_FREE || s->state == TIP_OVER))
        release(i);  // now: the next call may already ask for its socket, or its place for TLS
    return NET_OK;
}

CYW_CALL(int, reset, uint32_t i) {  // ends a connection at once. close() has to follow
    if (!used(i) || sides[i].kind != NET_TCP || status[i].state == NET_LISTENS)
        return NET_E_STATE;
    tip_break(&tip.sockets[i]);
    return NET_OK;  // step_tcp() tells it
}

static uint32_t bytes_of(const tip_piece_t *p) {
    uint32_t n = 0;
    for (; p; p = p->next)
        n += p->bytes;
    return n;
}

CYW_CALL(void, inspect, uint32_t i, net_watch_t *w) {
    const tip_socket_t *s = &tip.sockets[i];
    uint32_t now = cyw_time_ms();
    *w = (net_watch_t){
        .state = s->state, .sent = s->max - s->una, .unsent = s->ready - s->nxt, .window = s->wnd, .congestion = s->cwnd,
        .tries = s->tries, .rto = s->rto, .stuck = now - s->stuck_at, .heard = now - s->heard_at, .heard_data = now - s->data_at,
        .offered = s->rcv_adv - s->rcv_nxt, .unread = bytes_of(s->rx), .after_gap = bytes_of(s->later),
        .rx_in = status[i].rx_in, .rx_out = pico[i].rx_out, .tx_in = pico[i].tx_in, .tx_out = status[i].tx_out,
        .tx_wanted = pico[i].tx_wanted, .free = tip.free, .out = tip.out, .kept = tip.held, .no_room = tip.no_room,
        .timeouts = tip.timeouts, .fast = tip.fast, .round = now - tip.now,
    };
#if TIP_RECORD
    w->record = s->record, w->waits = s->turn ? now - s->asked_at : 0, w->owner = s->owns;
#endif
}

#ifdef CYW_NET_TLS
// Before connect(). trust: another number for each set of roots
CYW_CALL(int, tls_name, uint32_t i, const char name[CYW_NET_NAME], uint32_t trust) {
    if (!work_seeded || !*name || !used(i) || status[i].state != NET_OPEN)
        return NET_E_STATE;
    if (sides[i].kind != NET_TCP)
        return NET_E_UNSUPPORTED;
    if (sides[i].tls)
        tls_close(sides[i].tls);
    sides[i].tls = tls_open(i, name, trust);
    return NET_OK;
}

// After tls_name(): the program decides about the server, or no longer
CYW_CALL(int, tls_verify, uint32_t i, bool on) {
    if (!used(i) || status[i].state != NET_OPEN || !sides[i].tls)
        return NET_E_STATE;
    tls_asks(sides[i].tls, on);
    return NET_OK;
}
#endif

// A server does not answer a name with an empty part or one longer than 63, and the Pico would wait
static bool valid_name(const char text[CYW_NET_NAME]) {
    if (!memchr(text, 0, CYW_NET_NAME))
        return false;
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
    uint32_t ip, state = tip_dns_answer(0, &ip);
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
    tip_dns_ask(0, text);
    name.state = NAME_WAITS;
    tell_name();
    return NET_OK;
}

// Whom the chip asks for the time. name "" = CYW_NET_TIME_SERVER. ip: asked first, and the name if it does not answer.
// first_of_network: before both the server that DHCP names, if it names one
CYW_CALL(int, time_server, const char name[CYW_NET_NAME], uint32_t ip, bool first_of_network) {
    if (*name && !valid_name(name))
        return NET_E_ARGUMENT;
    memcpy(time_from.name, name, sizeof time_from.name);
    time_from.ip = ip;
    time_from.first_of_network = first_of_network;
    time_from.wanted = true;
    tip.now = cyw_time_ms();
    ask_time();
    return NET_OK;
}

// The first call makes the chip ask a server, if it does not do that already
CYW_CALL(int, time_read, net_clock_t *c) {
    if (!time_from.wanted) {
        time_from.wanted = true;
        tip.now = cyw_time_ms();
        ask_time();
    }
    return clock_read(c) ? NET_OK : NET_E_TIME;  // c->answers also then
}

static void tell_echo(void) {
    if (echo.state != NET_ECHO_WAITS || tip.echo.state == TIP_ECHO_WAITS)
        return;
    echo.us = tip.echo.us;
    publish();
    echo.state = tip.echo.state;
}

CYW_CALL(int, echo_ask, uint32_t ip, uint32_t limit_ms) {
    tip.now = cyw_time_ms();
    tip_echo_ask(ip, limit_ms);
    echo.state = NET_ECHO_WAITS;
    return NET_OK;
}

// ---- Main loop -----------------------------------------------------------------------------------

static void wake(void) {}  // the timer only ends cyw_sleep()

void cyw_setup(void) {
    cyw_timer(WAKE_US, wake);
}

#if CYW_NET_BARE
CYW_SHARED(volatile uint32_t, watch);  // the Pico writes a new number, and looks at the status after that

// True = it is not what was told, which is then brought up to date
static bool news(void *told, const void *now, size_t bytes) {
    if (!memcmp(told, now, bytes))
        return false;
    memcpy(told, now, bytes);
    return true;
}

// Signals once for each number, if something that a call of the Pico can wait for has changed in a round that was not over
// when the number came: the status of a socket, the answer for a name or to a ping, our address, the link, a key made of a
// password, a question of TLS
static void tell_change(void) {
    static net_status_t told[CYW_NET_SOCKETS];
    static net_name_t told_name;
    static net_echo_t told_echo;
    static net_address_t told_address;
    static uint32_t told_rest[3], answered;
#ifdef CYW_NET_TLS
    uint32_t rest[3] = {link_told(), key_made(), work_question()};
#else
    uint32_t rest[3] = {link_told(), key_made()};
#endif
    bool any = news(told, status, sizeof told);  // each part has to be remembered, so no ||
    any |= news(&told_name, &name, sizeof name);
    any |= news(&told_echo, &echo, sizeof echo);
    any |= news(&told_address, &address, sizeof address);
    any |= news(told_rest, rest, sizeof rest);
    if (!any)
        return;
    publish();
    if (watch != answered) {
        answered = watch;
        cyw_signal();
    }
}
#else
static void tell_change(void) {}
#endif

static bool idle(void) {
    if (busy || !link_idle() || CYW_BOX->seq != CYW_BOX->done || !bt_idle())
        return false;
    for (int i = 0; i < CYW_NET_SOCKETS; i++)
        if (status[i].state != NET_FREE && (pico[i].rx_out != seen[i].rx_out || pico[i].tx_in != seen[i].tx_in ||
                                            pico[i].tx_wanted != seen[i].tx_wanted || pico[i].tx_end != seen[i].tx_end))
            return false;
    return true;
}

static void do_round(void) {
    tip.now = cyw_time_ms();
    link_round();
    tip_dhcp_round();
    tip_dns_round();
#if CYW_NET_AP
    ap_net_round();
#endif
    tip_time_round();
    tell_name();
    for (int i = 0; i < CYW_NET_SOCKETS; i++) {
        if (!pico[i].spare)
            sides[i].spare_since = tip.now;
        seen[i] = pico[i];
        if (status[i].state == NET_FREE && !sides[i].listener)
            continue;
        if (sides[i].kind == NET_UDP)
            step_udp(i);
        else
            step_tcp(i);
    }
    tip_round();
    tell_echo();
    health.tcp_timeouts = tip.timeouts;
    health.tcp_fast = tip.fast;
    health.no_room = tip.no_room;
    health.blocks = tip.count;
    health.blocks_free = tip.free;
    health.blocks_least = tip.free_least;
    health.refused = tip.refused;
    health.no_send = no_send + tip.answers_lost;
#if CYW_NET_TLS && TIP_RECORD
    health.tls_records = tip_records();
#endif
}

void cyw_loop(void) {
    uint32_t start = cyw_time_us();
    more = false;
    if (started)
        do_round();
    tell_change();
    busy = key_round() || more;
    bt_loop();
    health.stack_left = cyw_stack_left();
    health.longest_us = most(health.longest_us, cyw_time_us() - start);
    uint32_t was = cyw_lock();  // an interrupt from here on ends the sleep at once
    if (idle())
        cyw_sleep();
    cyw_unlock(was);
}
