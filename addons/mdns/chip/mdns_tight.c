// SPDX-License-Identifier: MIT
// Multicast DNS on our own TCP/IP: what ../net_mdns.h needs from it.
#include "mdns_tight.h"
#include <string.h>
#include "../net_mdns.h"
#include "../../../firmware/sockets/link.h"

bool mdns_group(const uint8_t *frame) {
    static const uint8_t group[6] = {0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb};
    return !memcmp(frame, group, 6);
}

static const uint8_t *asker;  // while its question is looked at: where the frame came from

// An answer for one asker goes to where its question came from: nobody has to be asked for its address first, and the answer
// is not lost while that goes on
void mdns_send(const uint8_t *data, uint32_t bytes, uint32_t to, uint32_t port) {
    tip_ends_t e = {.ip = tip.nets[0].ip, .to_ip = to, .port = MDNS_PORT, .to_port = port};
    tip_sent_t why;
    bool group = (to & 0xf0) == 0xe0;
    uint8_t *place = asker && !group ? tip_datagram_to(asker, bytes) : tip_datagram_new(&e, bytes, &why);
    if (!place)
        return;  // no place in the radio's queue: like a packet that got lost on the air
    memcpy(place, data, bytes);
    link_calm(group);  // what goes to the group is an announcement, or an answer for all: nothing comes back for it
    tip_datagram_go(&e, bytes, MDNS_HOP_LIMIT);
    link_calm(false);
}

bool mdns_net_in(const tip_ends_t *e, const tip_in_t *in) {
    if (e->port != MDNS_PORT)
        return false;
    asker = in->frame + 6;
    net_mdns_in(e->to_ip, e->to_port, in->data, in->bytes);
    asker = NULL;
    return true;
}
