// What must always be true in our TCP/IP
#pragma once
#include <stdio.h>
#include <stdlib.h>
#include "tcpip.h"

#define MUST(x) ((x) ? (void)0 : (fprintf(stderr, "ERROR: %s is not true, line %d\n", #x, __LINE__), abort()))

static uint32_t pieces(const tip_piece_t *p) {
    uint32_t n = 0;
    for (; p; p = p->next)
        n += p->packet != NULL;
    return n;
}

static void invariants(void) {
    uint32_t held = 0, parts = 0, blocks = 0;
    for (const tip_socket_t *s = tip.sockets; s < tip.sockets + TIP_SOCKETS; s++) {
        uint32_t bytes = 0, n = 0, takes = 0;
        for (const tip_out_t *b = s->tx; b; b = b->next, n++) {
            MUST(b->start + b->bytes <= b->size && (b->size == TIP_PART || b->size == TIP_WHOLE));
            bytes += b->bytes;
            takes += b->size == TIP_PART ? 1 : TIP_PARTS;
        }
        MUST(n == s->sending && n <= TIP_SENDING && takes == s->parts);
        MUST(pieces(s->rx) + pieces(s->later) == s->held);
        parts += takes;
        held += s->held;
        MUST(s->state != TIP_FREE || (!n && !s->held));
        if (s->state < TIP_CONNECTS || s->state > TIP_OPEN)
            continue;
        MUST(after(s->nxt, s->una) >= 0 && after(s->max, s->nxt) >= 0);
        MUST(s->ready - s->una == bytes + s->inserted + (s->state != TIP_OPEN));  // the SYN
        MUST(after(s->max, s->ready) <= (s->end_wanted && !s->end_acked));
        MUST(after(s->rcv_adv, s->rcv_nxt) >= 0 && s->rcv_adv - s->rcv_nxt <= (TIP_WINDOW + TIP_RECORD) * TIP_MSS);
        MUST(s->mss >= 64 && s->mss <= TIP_MSS && (s->state != TIP_OPEN || s->cwnd));
        uint32_t last = s->rcv_nxt + 1;
        for (const tip_piece_t *p = s->later; p; p = p->next) {
            MUST(after(p->seq, last) >= 0 && p->bytes);
            MUST(after(p->seq + p->bytes, s->rcv_adv) <= 0);
            last = p->seq;
        }
    }
    for (const tip_half_t *p = tip.half; p < tip.half + TIP_HALF_OPEN; p++) {
        MUST(!p->request || (p->ends.to_port && p->complete && !p->quiet));
        held += p->request != NULL;
    }
    for (const tip_block_t *b = tip.free_list; b; b = b->next)
        blocks++;
    MUST(held == tip.held && held <= (TIP_LENT ? TIP_LENT : tip.count - TIP_RADIO - TIP_SHARE_SENDING) && blocks == tip.free);
    MUST(blocks + tip.out + (TIP_LENT ? tip.copies : held + tip.answers_waiting) == tip.count && parts + tip.free_parts == TIP_PARTS * tip.out);
}
