// The memory of received packets: blocks of the pool, or with TIP_LENT the memory of somebody else. Then each has its own,
// so the sanitizer sees what touches one too late or beside it
#pragma once
#include <string.h>
#include "invariants.h"

#ifndef TIP_BLOCKS
#define TIP_BLOCKS (TIP_LENT ? 14 : TIP_RECORD ? 56 : 32)
#endif
static tip_block_t pool[TIP_BLOCKS];
_Static_assert(TIP_BLOCKS >= TIP_BLOCKS_LEAST, "");
enum { TO_RECEIVE = TIP_LENT ? TIP_LENT : TIP_BLOCKS - TIP_RADIO - TIP_SHARE_SENDING - TIP_RECORD };

enum { BEFORE = 6 };  // 2 bytes before a multiple of 8

#if TIP_LENT
enum { PACKET = 1926 };  // as in the vendor firmware
static uint32_t packets_out;

static void *packet_new(void) {
    packets_out++;
    return malloc(PACKET);
}

void tip_packet_free(void *packet) {
    packets_out--;
    free(packet);
}
#define packet_back tip_packet_free
#else
enum { PACKET = TIP_BLOCK_BYTES };
#define packet_new tip_block_take
#define packet_back tip_block_give
#endif

static void packet_in(const uint8_t *frame, uint32_t bytes) {
    uint8_t *p = packet_new();
    MUST(p && BEFORE + bytes <= PACKET);
    memcpy(p + BEFORE, frame, bytes);
    if (!tip_input(0, p + BEFORE, bytes, TIP_LENT ? 0 : PACKET - BEFORE - bytes, p))  // where a lent one ends is not known
        packet_back(p);
#if TIP_LENT
    MUST(packets_out == tip.held - tip.copies + tip.answers_waiting);
#endif
    invariants();
}

uint32_t tip_lock(void) {
    return 0;
}

void tip_unlock(uint32_t was) {
    (void)was;
}

bool tip_frame_back(uint32_t net, uint8_t *frame, uint32_t bytes) {
    uint8_t *to = tip_frame_new(bytes);
    if (!to)
        return false;
    memcpy(to, frame, bytes);
    return tip_frame_send(net);
}
