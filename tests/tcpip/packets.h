// The memory of received packets: blocks of the pool, or with TIP_LENT the memory of somebody else. Then each has its own,
// so the sanitizer sees what touches one too late or beside it
#pragma once
#include <string.h>
#include "invariants.h"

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
    if (!tip_input(0, p + BEFORE, bytes, PACKET - BEFORE - bytes, p))
        packet_back(p);
#if TIP_LENT
    MUST(packets_out == tip.held);
#endif
    invariants();
}

uint32_t tip_lock(void) {
    return 0;
}

void tip_unlock(uint32_t was) {
    (void)was;
}

void tip_frame_back(uint32_t net, uint8_t *frame, uint32_t bytes) {
    uint8_t *to = tip_frame_new(bytes);
    if (to) {
        memcpy(to, frame, bytes);
        tip_frame_send(net);
    }
}
