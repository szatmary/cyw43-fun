// SPDX-License-Identifier: MIT
// The link of tight.c with the vendor firmware. Its interrupt only notes the packets, and they stay in its memory.
#include <string.h>
#include "../sockets/loop.h"
#include "firmware.h"
#include "../sockets/link.h"
#include "../ip/tcpip.h"

// start.c gives us at most 20 packets, those in this queue and those with waiting data together
enum { QUEUE = 32, KEPT = 20, SPARE = 4 };  // SPARE: there is always one for an ACK
_Static_assert(TIP_LENT + SPARE <= KEPT && QUEUE > KEPT, "");
static struct {
    uint8_t *frame;
    void *packet;
    uint32_t bytes;
} queue[QUEUE];
static volatile uint32_t queue_in, queue_out;
static fw_packet_t *out;

static uint32_t type_of(const uint8_t *frame) {
    return frame[12] << 8 | frame[13];
}

bool cyw_wifi_keep_packet(uint8_t *frame, uint32_t bytes, void *packet) {
    uint32_t type = type_of(frame);
    if ((type != 0x0800 && type != 0x0806) || cyw_wifi_interface())
        return false;
    if (!packet) {
        tip.no_room++;
        return false;
    }
    __typeof__(queue[0]) *q = &queue[queue_in % QUEUE];
    q->frame = frame;
    q->packet = packet;
    q->bytes = bytes;
    publish();
    queue_in++;
    return true;
}

// What was not kept: only what is no IP goes on to the Pico, events of the firmware and keys
bool cyw_wifi_on_packet(const uint8_t *frame, uint32_t bytes) {
    uint32_t type = type_of(frame);
    return type == 0x0800 || type == 0x0806 || type == 0x86dd;
}

void link_round(void) {
    while (queue_in != queue_out) {
        __typeof__(queue[0]) q = queue[queue_out % QUEUE];
        queue_out++;
        if (!net_input(q.frame, q.bytes, 0, q.packet))  // where its memory ends is not known
            link_free(q.packet);
    }
}

bool link_idle(void) {
    return queue_in == queue_out;
}

void link_awake(bool on) {}  // when the vendor firmware sleeps is its own matter

void link_free(void *packet) {
    cyw_wifi_free_packet(packet);
}

uint8_t *link_frame(uint32_t bytes) {
    uint32_t was = cyw_lock();
    out = fw_packet_new(((uint32_t *)FW_WL[1])[5], bytes);
    cyw_unlock(was);
    return out ? out->data : 0;
}

bool link_send(void) {
    uint32_t was = cyw_lock();
    int e = fw_packet_send(FW_WL[2], out, 0);
    cyw_unlock(was);
    return !e;
}

void link_calm(bool on) {}

bool link_back(uint8_t *frame, uint32_t bytes) {
    uint8_t *to = link_frame(bytes);
    if (!to)
        return false;
    memcpy(to, frame, bytes);
    return link_send();
}
