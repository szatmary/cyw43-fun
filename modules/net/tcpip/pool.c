// SPDX-License-Identifier: MIT
// Who gets how much of the shared memory. Received data waits in the packets in which it came, data to send in blocks.
//
// Each socket, in use or not, has a share of both that nobody else can take. So a connection always goes on, also when the
// readers of all others are slow. Of the rest a socket may have three times as much as stays free for the others: one alone
// gets 3/4 of it, two 3/7 each, and so on. Nobody has to give anything back for that.
#include <string.h>
#include "tcpip.h"

enum { STALE_MS = 1000 };

tip_block_t tip_blocks[TIP_BLOCKS];

// How many more somebody with `have` may take, when `spare` are neither in use nor a part of a share
static uint32_t more(int32_t have, int32_t share, int32_t spare) {
    enum { TIMES = 3 };
    int32_t extra = (TIMES * spare - (have > share ? have - share : 0)) / (TIMES + 1);
    return (have < share ? share - have : 0) + (extra > 0 ? extra : 0);
}

// ---- Received packets ----------------------------------------------------------------------------

// What it holds, and may still have to hold because its window says so
static uint32_t promised(const tip_socket_t *s) {
    if (s->state < TIP_CONNECTS || s->state > TIP_OPEN || s->ended)
        return s->held;
    uint32_t window = (s->rcv_adv - s->rcv_nxt + TIP_MSS - 1) / TIP_MSS, later = 0;
    for (const tip_piece_t *p = s->later; p; p = p->next)
        later++;
    return s->held - later + most(window, later);
}

// Who has sent nothing for a while will hardly fill its window now, so its promise does not keep memory from others. If
// it does all the same, and there is no memory, its data gets lost and it sends it again
static int32_t spare_packets(const tip_socket_t *promises_to) {
    int32_t spare = TIP_PACKETS;
    for (const tip_socket_t *s = tip.sockets; s < tip.sockets + TIP_SOCKETS; s++) {
        bool counts = promises_to && (s == promises_to || after(tip.now, s->data_at) < STALE_MS);
        spare -= most(counts ? promised(s) : s->held, s->state == TIP_LISTENS ? 0 : TIP_SHARE_PACKETS);
    }
    return spare;
}

uint32_t tip_may_promise(const tip_socket_t *s) {
    uint32_t have = promised(s);
    return have >= TIP_WINDOW ? 0 : least(more(have, TIP_SHARE_PACKETS, spare_packets(s)), TIP_WINDOW - have);
}

bool tip_may_hold(const tip_socket_t *s) {
    return tip.held < TIP_PACKETS && (s->held < TIP_SHARE_PACKETS || spare_packets(NULL) > 0);
}

tip_piece_t *tip_keep(tip_socket_t *s, tip_in_t *in) {
    _Static_assert(sizeof(tip_piece_t) + _Alignof(tip_piece_t) - 2 <= TIP_UDP_HEADERS, "it must fit over the headers");
    uintptr_t at = ((uintptr_t)in->frame + _Alignof(tip_piece_t) - 1) & ~(uintptr_t)(_Alignof(tip_piece_t) - 1);
    tip_piece_t *p = (tip_piece_t *)at;
    *p = (tip_piece_t){.packet = in->packet, .start = in->data - (uint8_t *)at, .bytes = in->bytes, .room = in->room};
    s->held++;
    tip.held++;
    return p;
}

tip_piece_t *tip_last(const tip_socket_t *s) {
    tip_piece_t *p = s->rx;
    while (p && p->next)
        p = p->next;
    return p;
}

void tip_join(tip_socket_t *s, tip_piece_t *p) {
    tip_piece_t *last = tip_last(s);
    p->next = NULL;
    *(last ? &last->next : &s->rx) = p;
}

// A datagram keeps its borders, so it needs its own piece there. They are read in order: the last one frees the packet
tip_piece_t *tip_keep_small(tip_socket_t *s, const tip_in_t *in) {
    tip_piece_t *last = tip_last(s);
    if (!last)
        return NULL;
    uint8_t *end = tip_piece_data(last) + last->bytes;
    uint32_t used = -(uintptr_t)end % _Alignof(tip_piece_t) + sizeof(tip_piece_t) + in->bytes;
    if (used > last->room)
        return NULL;
    tip_piece_t *p = (tip_piece_t *)(end + used - in->bytes) - 1;
    *p = (tip_piece_t){.packet = last->packet, .start = sizeof *p, .bytes = in->bytes, .room = last->room - used};
    memcpy(p + 1, in->data, in->bytes);
    last->packet = NULL;
    last->room = 0;
    return p;
}

void tip_drop(tip_socket_t *s, tip_piece_t *p) {
    if (!p->packet)
        return;
    s->held--;
    tip.held--;
    tip_packet_free(p->packet);
}

static void dropped_first(tip_socket_t *s) {
    tip_piece_t *p = s->rx;
    s->rx = p->next;
    tip_drop(s, p);
}

void tip_read(tip_socket_t *s, uint32_t bytes) {
    s->was_read = true;
    while (s->rx && bytes >= s->rx->bytes) {
        bytes -= s->rx->bytes;
        dropped_first(s);
    }
    if (bytes) {
        s->rx->start += bytes;
        s->rx->bytes -= bytes;
    }
}

void tip_read_datagram(tip_socket_t *s) {
    dropped_first(s);
}

// ---- Blocks with data to send --------------------------------------------------------------------

bool tip_may_send(const tip_socket_t *s, uint32_t blocks) {
    int32_t spare = TIP_BLOCKS;
    for (const tip_socket_t *k = tip.sockets; k < tip.sockets + TIP_SOCKETS; k++)
        spare -= most(k->sending, k->state == TIP_LISTENS ? 0 : TIP_SHARE_BLOCKS);
    return s->sending + blocks <= TIP_SENDING && more(s->sending, TIP_SHARE_BLOCKS, spare) >= blocks;
}

static uint32_t room_in(const tip_block_t *b) {
    return TIP_BLOCK - b->start - b->bytes;
}

// The first block with room: after it there are only empty ones
static tip_block_t *to_fill(const tip_socket_t *s) {
    tip_block_t *b = s->tx;
    while (b && !room_in(b))
        b = b->next;
    return b;
}

uint8_t *tip_grant(tip_socket_t *s) {
    if (!tip_may_send(s, 1))
        return NULL;
    tip_block_t *b = tip.free_blocks, **end = &s->tx;
    tip.free_blocks = b->next;
    b->next = NULL;
    b->start = b->bytes = 0;
    s->sending++;
    while (*end)
        end = &(*end)->next;
    *end = b;
    return b->data;
}

uint8_t *tip_space(tip_socket_t *s, uint32_t *bytes) {
    *bytes = 0;
    if (!to_fill(s) && !tip_grant(s))
        return NULL;
    tip_block_t *b = to_fill(s);
    *bytes = room_in(b);
    return b->data + b->start + b->bytes;
}

void tip_written(tip_socket_t *s, uint32_t bytes) {
    s->ready += bytes;
    for (tip_block_t *b = to_fill(s); bytes; b = b->next) {
        uint32_t n = least(bytes, room_in(b));
        b->bytes += n;
        bytes -= n;
    }
}

uint8_t *tip_ahead(const tip_socket_t *s, uint32_t at, uint32_t *bytes) {
    tip_block_t *b = to_fill(s);
    for (; at >= room_in(b); b = b->next)
        at -= room_in(b);
    *bytes = room_in(b) - at;
    return b->data + b->start + b->bytes + at;
}

bool tip_insert(tip_socket_t *s, const void *data, uint32_t bytes) {
    if (s->inserted)
        return false;
    memcpy(s->insert, data, bytes);
    s->inserted = bytes;
    s->insert_at = s->ready;
    s->ready += bytes;
    return true;
}

static void copy_blocks(const tip_socket_t *s, uint32_t at, uint8_t *to, uint32_t bytes) {
    const tip_block_t *b = s->tx;
    for (; bytes; b = b->next) {
        uint32_t n = at < b->bytes ? least(b->bytes - at, bytes) : 0;
        memcpy(to, b->data + b->start + at, n);
        at = at > b->bytes ? at - b->bytes : 0;
        to += n;
        bytes -= n;
    }
}

void tip_copy_out(const tip_socket_t *s, uint32_t at, uint8_t *to, uint32_t bytes) {
    uint32_t before = s->inserted ? s->insert_at - s->una : ~0u, n = at < before ? least(bytes, before - at) : 0;
    copy_blocks(s, at, to, n);
    if (n == bytes)
        return;
    at += n;
    to += n;
    bytes -= n;
    n = at - before < s->inserted ? least(bytes, before + s->inserted - at) : 0;
    if (n)
        memcpy(to, s->insert + (at - before), n);
    copy_blocks(s, at + n - s->inserted, to + n, bytes - n);
}

static void free_block(tip_socket_t *s) {
    tip_block_t *b = s->tx;
    s->tx = b->next;
    s->sending--;
    b->next = tip.free_blocks;
    tip.free_blocks = b;
}

void tip_sent_bytes(tip_socket_t *s, uint32_t bytes) {
    uint32_t before = s->insert_at - s->una;
    if (s->inserted && bytes > before) {
        uint32_t n = least(bytes - before, s->inserted);
        s->insert_at += n;
        s->inserted -= n;
        memmove(s->insert, s->insert + n, s->inserted);
        bytes -= n;
    }
    for (tip_block_t *b; (b = s->tx);) {
        uint32_t n = least(bytes, b->bytes);
        b->start += n;
        b->bytes -= n;
        bytes -= n;
        if (b->bytes || (s->lent && b->start < TIP_BLOCK))
            break;
        free_block(s);
    }
}

void tip_forget_later(tip_socket_t *s) {
    for (tip_piece_t *p; (p = s->later);) {
        s->later = p->next;
        tip_drop(s, p);
    }
}

void tip_forget(tip_socket_t *s) {
    while (s->tx)
        free_block(s);
    while (s->rx)
        dropped_first(s);
    tip_forget_later(s);
    memset(s, 0, sizeof *s);
}

void tip_start(void) {
    memset(&tip, 0, sizeof tip);
    for (tip_block_t *b = tip_blocks; b < tip_blocks + TIP_BLOCKS; b++) {
        b->next = tip.free_blocks;
        tip.free_blocks = b;
    }
}
