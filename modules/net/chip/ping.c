// SPDX-License-Identifier: MIT
#include "ping.h"

void ping_start(net_ping_t *p, uint32_t every_ms, uint32_t reply_ms, uint16_t bytes, uint32_t now) {
    *p = (net_ping_t){.every_ms = every_ms, .reply_ms = reply_ms, .bytes = bytes, .heard_at = now, .sent_at = now};
}

bool ping_round(net_ping_t *p, bool blocked, uint32_t now) {
    if (!p->every_ms)
        return true;
    if (p->sent)
        p->sent_at = now;
    // An answer cannot come if there is no room for it. Then it has to do that the TCP over there has our bytes
    if (p->heard || (blocked && p->owed && !p->wanted && !p->left)) {
        p->heard_at = now;
        p->owed = false;
    }
    p->heard = p->sent = false;
    bool silent = !p->owed && now - p->heard_at >= p->every_ms;  // also while we send
    if (now - p->sent_at >= p->every_ms || silent) {
        if (!p->owed)
            p->owed_at = now;
        p->wanted = p->owed = true;
        p->sent_at = now;
    }
    return !p->owed || now - p->owed_at < p->reply_ms;
}

void ping_sent(net_ping_t *p, uint32_t unacked) {
    p->wanted = false;
    p->before = unacked;
    p->left = sizeof p->bytes;
}

uint32_t ping_acknowledged(net_ping_t *p, uint32_t bytes) {
    uint32_t others = bytes < p->before ? bytes : p->before, own = bytes - others;
    if (!p->left)
        return 0;
    own = own < p->left ? own : p->left;
    p->before -= others;
    p->left -= own;
    return own;
}
