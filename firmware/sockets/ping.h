// SPDX-License-Identifier: MIT
// Keeps a connection alive while the Pico is busy: sends some bytes when nothing was sent for a while, and notices that
// the other side has died. It knows no protocol. The Pico gives the bytes, here for MQTT its PINGREQ, and says where they
// may stand (net_control_t.whole). The answer goes to the Pico like everything that comes.
#pragma once
#include <stdbool.h>
#include <stdint.h>

typedef struct {
    uint32_t every_ms, reply_ms;  // every_ms 0 = off
    uint16_t bytes;
    bool heard, sent;       // since the last round
    bool wanted;            // has to go out as soon as it may
    bool owed;              // no sign of life since it is wanted
    uint32_t heard_at, sent_at, owed_at;
    uint32_t before, left;  // while it is not acknowledged: bytes that were sent before it, and its own
} net_ping_t;

void ping_start(net_ping_t *p, uint32_t every_ms, uint32_t reply_ms, uint16_t bytes, uint32_t now);
// Once in each round. blocked: the Pico does not read, so the other side may have no room to send an answer. False = it is dead
bool ping_round(net_ping_t *p, bool blocked, uint32_t now);
static inline bool ping_due(const net_ping_t *p) {
    return p->wanted && !p->left;
}
void ping_sent(net_ping_t *p, uint32_t unacked);  // behind so many bytes that are not acknowledged
uint32_t ping_acknowledged(net_ping_t *p, uint32_t bytes);  // gives how many of them were not the Pico's
