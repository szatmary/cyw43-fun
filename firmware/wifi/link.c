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
#if CYW_NET_AP
#include "ap.h"
#endif
#if CYW_NET_ESPNOW
#include "../../addons/espnow/chip/espnow_link.h"
#endif
#include "ccmp.h"
#include "join.h"
#include "link.h"
#include "mac.h"
#include "parts.h"
#include "radio.h"
#include "vendor_tables.h"
#include "wipe.h"
#include "wpa.h"
#include "wpa_parts.h"

enum { LOOK_US = 10, FAST = 1, QUEUE = 64 };  // the shortest frames for us need an answer 42 us after they begin

CYW_SHARED(link_count_t, radio);
CYW_SHARED(link_joined_t, joined);
static wmac_frame_t *volatile queue[QUEUE];  // those that have come
static volatile uint32_t queue_in, queue_out;
_Static_assert((int)QUEUE >= (int)PACKETS, "");
enum { CHECK_US = 1000000 };  // between looks at the temperature, 0.13 ms each
static volatile bool busy;  // the main loop has the radio
static uint32_t looked;     // cycles, end of the last look
static uint8_t me[6];       // our address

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

static void keep_calibrated(void) {
    static uint32_t checked;
    if (radio_us() - checked < CHECK_US)
        return;
    take_radio();
    if (mac_calibrate())
        checked = radio_us();
    give_radio();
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

static void number(uint8_t *f) {
    static uint16_t last;
    last += 16;
    memcpy(f + 22, &last, 2);
}

bool radio_send(uint8_t *f, uint32_t bytes, bool fast) {  // false = the queue is full
    number(f);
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

// ---- For net.c or tight.c -----------------------------------------------------------------------

static uint8_t out[WMAC_MOST] __attribute__((aligned(4)));
static bool calm;  // see link_calm()
static uint8_t *const ethernet_out = out + HEAD + CCMP_HEAD + SNAP - ETHERNET;  // so the type and the data can stay there

// It is changed, and needs room around it as there is in out[]
static bool send_ethernet(uint8_t *ethernet, uint32_t bytes) {
    uint8_t to[6], *f = ethernet - (ethernet_out - out);
#if CYW_NET_AP
    if (ap_on())
        return ap_send(ethernet, me, ethernet + ETHERNET, bytes - ETHERNET);
#endif
    if (!join_ready())
        return false;
    memcpy(to, ethernet, 6);  // the places overlap
    join_head(f, to, calm);
    memcpy(f + HEAD + CCMP_HEAD, snap, SNAP);
    return radio_send(f, ccmp_seal(f, SNAP + bytes - ETHERNET), FAST);
}

#ifdef CYW_NET_TIGHT
static uint32_t out_bytes;

void link_calm(bool on) {
    calm = on;
}

static bool ready(void) {
#if CYW_NET_AP
    if (ap_on())
        return true;
#endif
    return join_ready();
}

uint8_t *link_frame(uint32_t bytes) {
    out_bytes = bytes;
    return mac_full() || !ready() ? NULL : ethernet_out;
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

// content: from the type on, and before it in m is room for two addresses
static bool got_packet(wmac_frame_t *m, const uint8_t to[6], const uint8_t from[6], uint8_t *content, uint32_t bytes) {
    uint8_t *ethernet = content - ETHERNET;
    memmove(ethernet + 6, from, 6);  // first, the places overlap
    memmove(ethernet, to, 6);
    bytes += ETHERNET;
    return net_input(ethernet, bytes, m->data + sizeof m->data - (ethernet + bytes), m);
}

bool join_packet(wmac_frame_t *m, uint8_t *content, uint32_t bytes) {
    return got_packet(m, m->data + 4, m->data + 16, content + SNAP, bytes - SNAP);
}

#if CYW_NET_AP
bool ap_packet(wmac_frame_t *m, const uint8_t to[6], const uint8_t from[6], uint8_t *content, uint32_t n) {
    return got_packet(m, to, from, content, n);
}
#endif

void join_link(bool up) {
    int e = net_link(up);
    if (e)
        joined.error = e;
}

static bool serves(void) {
#if CYW_NET_AP
    return ap_on();
#else
    return false;
#endif
}

// ---- For ESP-NOW: frames between stations, with no access point between them ------------------------

static bool answer_waits;  // link_awake()
static uint32_t own_channel;  // where ESP-NOW listens while no network is wanted. 0 = it is off

static void stay_awake(void) {  // a station that sleeps between the beacons does not hear the others
    join_awake(answer_waits || own_channel);
}

#if CYW_NET_ESPNOW
static bool alone;  // it listens there now

static void keep_alone(void) {
    bool is = own_channel && !join_wanted() && !serves();
    if (is && !alone) {
        mac_rest(false);
        radio_tune(own_channel);
        radio_join(me, 0);  // nobody sends from our own address, so no access point is heard: only the frames of mac_strangers()
    }
    alone = is;
}

bool link_direct(uint32_t channel) {
    if (channel > CYW_CHANNEL_LAST || (channel && channel < CYW_CHANNEL_FIRST))
        return false;
    if (!channel)
        channel = own_channel ? own_channel : CYW_CHANNEL_FIRST;
    if (channel != own_channel)
        alone = false;  // so keep_alone() goes there
    own_channel = channel;
    mac_strangers(true);
    stay_awake();
    return true;
}

uint32_t link_channel(void) {
#if CYW_NET_AP
    if (ap_on())
        return ap_channel();
#endif
    return join_wanted() ? join_up() ? join_channel : 0 : own_channel;
}

bool link_direct_send(uint8_t *f, uint32_t bytes) {
    if (!link_channel())
        return false;
    memcpy(f + 10, me, 6);
    number(f);
    return mac_send_watched(f, bytes, false);
}

link_sent_t link_direct_sent(void) {
    mac_fate_t fate = mac_fate();
    return fate == MAC_ON_ITS_WAY ? LINK_ON_ITS_WAY : fate == MAC_ARRIVED ? LINK_ARRIVED : LINK_LOST;
}
#endif

static bool got_frame(wmac_frame_t *m) {
#if CYW_NET_ESPNOW
    if (espnow_frame(m))
        return false;
#endif
#if CYW_NET_AP
    if (ap_on())
        return ap_frame(m);
#endif
    return join_frame(m);
}

void link_round(void) {
    while (queue_in != queue_out) {
        wmac_frame_t *m = queue[queue_out % QUEUE];
        queue_out++;
        if (!got_frame(m))
            give_back(m);
    }
#if CYW_NET_AP
    ap_step();
#endif
#if CYW_NET_ESPNOW
    keep_alone();
#endif
    join_step();
    keep_calibrated();
    if (join_channel)  // after a try that failed it is searched again, and was found all the same
        joined.channel = join_channel, joined.dbm = join_dbm;
    joined.unfit |= join_unfit;
    joined.up = join_up();
}

bool link_idle(void) {
    return queue_in == queue_out && !join_busy();
}

void link_awake(bool on) {
    answer_waits = on;
    stay_awake();
}

uint32_t link_told(void) {
    return joined.up | (uint8_t)joined.error << 8;
}

// ---- For the Pico -------------------------------------------------------------------------------

CYW_CALL(int, radio_start, const link_start_t *s) {
    cyw_stack_mark();
    packets_begin();
    int e = start(s->address);
    memcpy(me, s->address, 6);
    mac_rest(true);
    join_begin(me);
    wpa_seed(s->seed);
    looked = cyw_cycles();
    cyw_timer(LOOK_US, look);
    return e;
}

CYW_CALL(void, radio_leave) {
    if (serves())
        return;
    join_leave();
    mac_rest(true);
#if CYW_NET_ESPNOW
    alone = false;
#endif
    joined = (link_joined_t){0};
}

// NET_E_STATE = we are an access point
CYW_CALL(int, radio_enter, const link_network_t *n) {
    bool can = !serves();
    if (can) {
        radio_leave();
        mac_rest(false);
        join_network(n->name, n->password);
    }
    wipe((void *)n, sizeof *n);  // the arguments stay until the next call that has some
    return can ? NET_OK : NET_E_STATE;
}

#if CYW_NET_AP
// NET_E_STATE = we are in a network, or search one, or are an access point already. secret: with the key in n, else open to all
CYW_CALL(int, radio_open, const link_open_t *n, uint32_t channel, bool secret) {
    bool can = !join_wanted() && !ap_on();
    int e = !can ? NET_E_STATE : ap_open(me, n->name, secret ? n->key : NULL, channel) ? NET_OK : NET_E_ARGUMENT;
    wipe((void *)n, sizeof *n);
    return e;
}

CYW_CALL(void, radio_close) {
    ap_close();
}

CYW_CALL(bool, radio_is_open) {  // also while it says goodbye
    return ap_on();
}

CYW_CALL(uint32_t, radio_stations, link_stations_t *s) {
    return ap_stations(s->address);
}
#endif

CYW_CALL(void, radio_count, link_frames_t *f) {  // since the start
    *f = (link_frames_t){.mac = count, .old = ccmp_old, .wrong = ccmp_wrong, .waiting = mac_waiting(),
                         .joins = join_times, .keys = ccmp_new};
    uint32_t now = radio_us();
    f->beacon_ms = (now - f->mac.beacon_at) / 1000, f->ours_ms = (now - f->mac.ours_at) / 1000;
}
