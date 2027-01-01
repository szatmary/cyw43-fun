// SPDX-License-Identifier: MIT
// Between net.c and the radio without vendor firmware, examples/wifi_bare/wmac.c. An EXPERIMENT, see
// docs/net-without-firmware.md. A timer interrupt looks for frames, acknowledges them and sends those that wait. The main
// loop opens what came and fills the queue for sending. Joining and keys are the work of the Pico.
#include <string.h>
#ifdef CYW_NET_TIGHT
#include "../chip/loop.h"
#include "../chip/link.h"
#include "../tcpip/tcpip.h"
enum { PACKETS = TIP_BLOCKS };
#else
#include "../chip/net.h"
enum { PACKETS = 8 };
#endif
#include "ccmp.h"
#include "link.h"
#include "mac.h"

enum { HEAD = 24, LLC = 6, ETHERNET = 12 };  // the last without the type
enum { BEACON = 0x80, DATA = 0x08, TO_NET = 1, FROM_NET = 2, MORE = 4, HIDDEN = 0x40 };
enum { LOOK_US = 10, FAST = 1, QUEUE = 64 };  // the shortest frames for us need an answer 42 us after they begin

CYW_QUEUE(wmac_frame_t, to_pico, 4);
CYW_SHARED(link_count_t, radio);
static uint8_t me[6], home[6];  // home: the access point
static wmac_frame_t *volatile queue[QUEUE];  // those that have come
static volatile uint32_t queue_in, queue_out;
_Static_assert((int)QUEUE >= (int)PACKETS, "");
static bool keyed;          // the keys of this access point are there
static volatile bool busy;  // the main loop has the radio
static uint32_t looked;     // cycles, end of the last look

// ---- The radio ----------------------------------------------------------------------------------

#ifdef CYW_NET_TIGHT  // in the blocks of ../tcpip/pool.c, which also gets back what net_input() has kept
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
static wmac_frame_t *place;  // for the next frame

wmac_frame_t *mac_place(void) {
    if (!place && !(place = packet_new()))
        radio.full++;
    return place;
}

void mac_take(const wmac_frame_t *m) {  // the one from mac_place()
    queue[queue_in % QUEUE] = place;
    place = NULL;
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

static bool transmit(uint8_t *f, uint32_t bytes, bool fast) {  // false = the queue is full
    static uint16_t number;
    number += 16;
    memcpy(f + 22, &number, 2);
    return mac_send(f, bytes, fast);
}

// ---- For net.c or tight.c -----------------------------------------------------------------------

static uint8_t out[WMAC_MOST] __attribute__((aligned(4)));
static uint8_t *const ethernet_out = out + HEAD + CCMP_HEAD + LLC - ETHERNET;  // so the type and the data can stay there

// It is changed, and needs room around it as there is in out[]
static bool send_ethernet(uint8_t *ethernet, uint32_t bytes) {
    static const uint8_t llc[LLC] = {0xaa, 0xaa, 3};
    uint8_t to[6], *f = ethernet - (ethernet_out - out);
    if (!keyed)
        return false;
    memcpy(to, ethernet, 6);  // the places overlap
    memset(f, 0, HEAD);
    f[0] = DATA, f[1] = TO_NET, f[2] = 0x3a, f[3] = 1;  // how long the acknowledgement takes after it, us
    memcpy(f + 4, home, 6), memcpy(f + 10, me, 6), memcpy(f + 16, to, 6);
    memcpy(f + HEAD + CCMP_HEAD, llc, LLC);
    return transmit(f, ccmp_seal(f, LLC + bytes - ETHERNET), FAST);
}

#ifdef CYW_NET_TIGHT
static uint32_t out_bytes;

uint8_t *link_frame(uint32_t bytes) {
    out_bytes = bytes;
    return mac_full() ? NULL : ethernet_out;
}

bool link_send(void) {
    return send_ethernet(ethernet_out, out_bytes);
}

bool link_back(uint8_t *frame, uint32_t bytes) {  // only copied into the memory of the radio
    return send_ethernet(frame, bytes);
}
#else
err_t link_out(struct netif *n, struct pbuf *p) {
    if (p->tot_len < ETHERNET + 2 || p->tot_len > 1514)
        return ERR_VAL;
    if (!keyed)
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

static bool got(wmac_frame_t *m) {  // true = it is kept
    uint8_t *f = m->data, *p = f + HEAD + CCMP_HEAD;
    if ((f[0] & 0x0c) == DATA && f[1] & HIDDEN) {
        if ((f[0] & 0xcf) != DATA || (f[1] & 3) != FROM_NET || f[1] & MORE || f[22] & 15)
            return false;  // pieces of a frame are not put together
        int n = ccmp_open(f, m->bytes, m->opened);
        if (n < LLC + 2)
            return false;
        if (p[LLC] != 0x88 || p[LLC + 1] != 0x8e) {
            static const uint8_t llc[LLC] = {0xaa, 0xaa, 3};
            if (memcmp(p, llc, LLC))
                return false;
            uint8_t *ethernet = p + LLC - ETHERNET;
            memcpy(ethernet + 6, f + 16, 6);  // from. First, the places overlap
            memcpy(ethernet, f + 4, 6);
            uint32_t bytes = ETHERNET + n - LLC;
            return net_input(ethernet, bytes, m->data + sizeof m->data - (ethernet + bytes), m);
        }
        m->opened = true;  // a message about keys
    }
    // While the Pico is busy its queue must have room for more than beacons
    if (f[0] != BEACON || to_pico.queue.in == *(volatile uint32_t *)&to_pico.queue.out)
        cyw_push(to_pico, m);
    return false;
}

void link_round(void) {
    while (queue_in != queue_out) {
        wmac_frame_t *m = queue[queue_out % QUEUE];
        queue_out++;
        if (!got(m))
            give_back(m);
    }
}

bool link_idle(void) {
    return queue_in == queue_out;
}

enum { STACK_BYTES = 4096, UNUSED = 0x5354414b };  // the first as in chip/chip.ld

static void mark_stack(void) {
    uint32_t sp;
    __asm volatile("mov %0, sp" : "=r"(sp));
    for (volatile uint32_t *p = (uint32_t *)(CYW_RAM_TOP - STACK_BYTES); (uint32_t)p < sp - 256; p++)
        *p = UNUSED;
}

uint32_t cyw_stack_left(void) {
    const volatile uint32_t *p = (uint32_t *)(CYW_RAM_TOP - STACK_BYTES);
    while (*p == UNUSED)
        p++;
    return (uint32_t)p - (CYW_RAM_TOP - STACK_BYTES);
}

// ---- For the Pico -------------------------------------------------------------------------------

CYW_CALL(int, radio_start, const uint8_t address[6], int dbm) {
    memcpy(me, address, 6);
    mark_stack();
    packets_begin();
    int e = start(address, dbm);
    looked = cyw_cycles();
    cyw_timer(LOOK_US, look);
    return e;
}

CYW_CALL(int, radio_tune, uint32_t channel) {
    take_radio();
    int e = tune(channel);
    give_radio();
    return e;
}

CYW_CALL(void, radio_slot, bool is_short) {
    take_radio();
    slot(is_short);
    give_radio();
}

CYW_CALL(void, radio_join, const uint8_t address[6]) {
    take_radio();
    memcpy(home, address, 6);
    keyed = false;
    join(address);
    give_radio();
}

CYW_CALL(void, radio_forget) {
    keyed = false;
    ccmp_forget();
}

CYW_CALL(void, radio_key, const link_key_t *k) {
    if (k->bytes > sizeof k->key)
        return;
    take_radio();
    ccmp_key(k->which, k->key, k->bytes, k->last);
    keyed |= k->which == CCMP_PAIR;
    give_radio();
}

CYW_CALL(void, radio_count, wmac_count_t *c) {  // of wmac.c
    *c = count;
}

// As send() in wmac.c, but the numbers of the frame come from here, where those of net.c come from too
CYW_CALL(int, radio_send, const uint8_t frame[WMAC_MOST], uint32_t bytes, uint32_t fast) {
    static uint8_t f[WMAC_MOST];
    if (bytes > WMAC_MOST)
        return 0;
    memcpy(f, frame, bytes);
    if (f[1] & HIDDEN)
        bytes = ccmp_seal(f, bytes - HEAD - CCMP_HEAD - CCMP_PROOF);
    return transmit(f, bytes, fast);
}
