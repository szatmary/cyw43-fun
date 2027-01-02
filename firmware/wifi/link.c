// SPDX-License-Identifier: MIT
// Between net.c and the radio without vendor firmware, firmware/radio/wmac.c. An EXPERIMENT, see
// docs/net-without-firmware.md. A timer interrupt looks for frames, acknowledges them and sends those that wait. The main
// loop opens what came and fills the queue for sending. join.c and wpa.c run there too, so the board gets new keys and
// comes back into its network while the Pico does nothing.
#include <string.h>
#ifdef CYW_NET_TIGHT
#include "../sockets/loop.h"
#include "../sockets/link.h"
#include "../ip/tcpip.h"
enum { PACKETS = TIP_BLOCKS };
#else
#include "../lwip/net.h"
enum { PACKETS = 8 };
#endif
#include "ccmp.h"
#include "join.h"
#include "link.h"
#include "mac.h"
#include "parts.h"
#include "radio.h"
#include "wipe.h"
#include "wpa.h"
#include "wpa_parts.h"

enum { LOOK_US = 10, FAST = 1, QUEUE = 64 };  // the shortest frames for us need an answer 42 us after they begin

CYW_SHARED(link_count_t, radio);
CYW_SHARED(link_joined_t, joined);
static wmac_frame_t *volatile queue[QUEUE];  // those that have come
static volatile uint32_t queue_in, queue_out;
_Static_assert((int)QUEUE >= (int)PACKETS, "");
static volatile bool busy;  // the main loop has the radio
static uint32_t looked;     // cycles, end of the last look

// ---- The radio ----------------------------------------------------------------------------------

#ifdef CYW_NET_TIGHT  // in the blocks of ../ip/pool.c, which also gets back what net_input() has kept
_Static_assert(sizeof(wmac_frame_t) <= TIP_BLOCK_BYTES, "");
#define packet_new tip_block_take
#define give_back tip_block_give

static void packets_begin(void) {}
#else
static wmac_frame_t packets[PACKETS], *unused[PACKETS];  // the first `unused_count` of them
static volatile uint32_t unused_count;

static wmac_frame_t *packet_new(void) {
    return unused_count ? unused[--unused_count] : NULL;
}

static void give_back(wmac_frame_t *m) {
    uint32_t was = cyw_lock();
    unused[unused_count++] = m;
    cyw_unlock(was);
}

static void packets_begin(void) {
    for (uint32_t i = 0; i < PACKETS; i++)
        unused[i] = &packets[i];
    unused_count = PACKETS;
}
#endif

wmac_frame_t *mac_place(void) {
    wmac_frame_t *m = packet_new();
    radio.full += !m;
    return m;
}

void mac_take(wmac_frame_t *m) {
    queue[queue_in % QUEUE] = m;
    publish();
    queue_in++;
}

static uint32_t larger(uint32_t a, uint32_t b) {
    return a > b ? a : b;
}

static void look(void) {
    if (busy)
        return;
    uint32_t t = cyw_cycles();
    radio.deaf = larger(radio.deaf, t - looked);
    mac_poll();
    looked = cyw_cycles();
    radio.cycles += looked - t;
}

static void take_radio(void) {
    busy = true;
    publish();
}

static void give_radio(void) {
    looked = cyw_cycles();
    publish();
    busy = false;
}

// ---- For join.c ---------------------------------------------------------------------------------

void radio_tune(uint32_t channel) {
    take_radio();
    int e = tune(channel);
    give_radio();
    if (e)
        joined.error = e;
}

void radio_visit(uint32_t channel, bool away) {
    take_radio();
    int e = visit(channel, away);
    give_radio();
    if (e)
        joined.error = e;
}

void radio_slot(bool is_short) {
    take_radio();
    slot(is_short);
    give_radio();
}

void radio_join(const uint8_t address[6], uint32_t rates) {
    take_radio();
    join(address, rates);
    give_radio();
}

bool radio_send(uint8_t *f, uint32_t bytes, bool fast) {  // false = the queue is full
    static uint16_t number;
    number += 16;
    memcpy(f + 22, &number, 2);
    return mac_send(f, bytes, fast);
}

void radio_doze(uint32_t number, uint32_t interval) {
    mac_doze(number, interval);
}

void radio_doze_group(bool more) {
    mac_doze_group(more);
}

doze_wish_t radio_doze_wish(void) {
    return mac_doze_wish();
}

bool radio_asleep(void) {
    return mac_asleep();
}

uint32_t radio_waiting(void) {
    return mac_waiting();
}

uint32_t radio_lost(void) {
    return count.lost;
}

// ---- For net.c or tight.c -----------------------------------------------------------------------

static uint8_t out[WMAC_MOST] __attribute__((aligned(4)));
static uint8_t *const ethernet_out = out + HEAD + CCMP_HEAD + SNAP - ETHERNET;  // so the type and the data can stay there

// It is changed, and needs room around it as there is in out[]
static bool send_ethernet(uint8_t *ethernet, uint32_t bytes) {
    uint8_t to[6], *f = ethernet - (ethernet_out - out);
    if (!join_ready())
        return false;
    memcpy(to, ethernet, 6);  // the places overlap
    join_head(f, to);
    memcpy(f + HEAD + CCMP_HEAD, snap, SNAP);
    return radio_send(f, ccmp_seal(f, SNAP + bytes - ETHERNET), FAST);
}

#ifdef CYW_NET_TIGHT
static uint32_t out_bytes;

uint8_t *link_frame(uint32_t bytes) {
    out_bytes = bytes;
    return mac_full() || !join_ready() ? NULL : ethernet_out;
}

bool link_send(void) {
    return send_ethernet(ethernet_out, out_bytes);
}

bool link_back(uint8_t *frame, uint32_t bytes) {  // only copied into the memory of the radio
    return !mac_full() && send_ethernet(frame, bytes);
}
#else
err_t link_out(struct netif *n, struct pbuf *p) {
    if (p->tot_len < ETHERNET + 2 || p->tot_len > 1514)
        return ERR_VAL;
    if (!join_up())
        return ERR_IF;
    pbuf_copy_partial(p, ethernet_out, p->tot_len, 0);
    if (send_ethernet(ethernet_out, p->tot_len)) {
        health.frames_out++;
        return ERR_OK;
    }
    health.no_send++;
    return ERR_MEM;  // lwIP sends it again later
}

static bool net_input(uint8_t *frame, uint32_t bytes, uint32_t room, void *packet) {
    net_frame(frame, bytes, 0);
    return false;
}
#endif

bool join_packet(wmac_frame_t *m, uint8_t *content, uint32_t bytes) {
    uint8_t *ethernet = content + SNAP - ETHERNET;
    memcpy(ethernet + 6, m->data + 16, 6);  // from. First, the places overlap
    memcpy(ethernet, m->data + 4, 6);
    bytes += ETHERNET - SNAP;
    return net_input(ethernet, bytes, m->data + sizeof m->data - (ethernet + bytes), m);
}

void join_link(bool up) {
    int e = net_link(up);
    if (e)
        joined.error = e;
}

void join_moved(void) {
    net_moved();
}

void link_round(void) {
    while (queue_in != queue_out) {
        wmac_frame_t *m = queue[queue_out % QUEUE];
        queue_out++;
        if (!join_frame(m))
            give_back(m);
    }
    join_step();
    if (join_channel)  // after a try that failed it is searched again, and was found all the same
        joined.channel = join_channel, joined.dbm = join_dbm;
    joined.up = join_up();
}

bool link_idle(void) {
    return queue_in == queue_out;
}

uint32_t link_told(void) {
    return joined.up | (uint8_t)joined.error << 8;
}

// ---- For the Pico -------------------------------------------------------------------------------

CYW_CALL(int, radio_start, const link_start_t *s) {
    cyw_stack_mark();
    packets_begin();
    int e = start(s->address, WMAC_DBM);
    join_begin(s->address);
    wpa_seed(s->seed);
    looked = cyw_cycles();
    cyw_timer(LOOK_US, look);
    return e;
}

CYW_CALL(void, radio_leave) {
    join_leave();
    joined = (link_joined_t){0};
}

CYW_CALL(void, radio_enter, const link_network_t *n) {
    radio_leave();
    wpa_pmk(n->key);
    join_network(n->name);
    wipe((void *)n, sizeof *n);  // the arguments stay until the next call that has some
}

CYW_CALL(void, radio_count, link_frames_t *f) {  // since the start
    *f = (link_frames_t){.mac = count, .old = ccmp_old, .wrong = ccmp_wrong, .waiting = mac_waiting(),
                         .joins = join_times, .keys = ccmp_new};
    uint32_t now = radio_us();
    f->beacon_ms = (now - f->mac.beacon_at) / 1000, f->ours_ms = (now - f->mac.ours_at) / 1000;
}
