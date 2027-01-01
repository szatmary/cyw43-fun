// SPDX-License-Identifier: MIT
// Who gets how much of the shared memory. All that waits for something is in blocks of one pool: received data where it came
// in, and data to send. With TIP_LENT the radio has packets of its own, and lends us so many of them for received data.
//
// Each socket, in use or not, has a share to receive and to send that nobody else can take, and the radio has TIP_RADIO
// blocks. So a connection always goes on, also when the readers of all others are slow. Of the rest a socket may have
// three times as much as stays free for the others: one alone gets 3/4 of it, two 3/7 each, and so on. Nobody has to give
// anything back for that.
#include <string.h>
#include "tcpip.h"

enum { STALE_MS = 1000 };
enum { ALL = (1 << TIP_PARTS) - 1, CUT = 1 << TIP_PARTS };  // in tip.used_parts

tip_block_t tip_blocks[TIP_BLOCKS];
_Static_assert(sizeof(tip_block_t) == TIP_BLOCK_BYTES && sizeof(tip_out_t) <= TIP_PART_BYTES - TIP_PART, "");

// How many more somebody with `have` may take, when `spare` are neither in use nor a part of a share
static uint32_t more(int32_t have, int32_t share, int32_t spare) {
    enum { TIMES = 3 };
    int32_t extra = (TIMES * spare - (have > share ? have - share : 0)) / (TIMES + 1);
    return (have < share ? share - have : 0) + (extra > 0 ? extra : 0);
}

// ---- Blocks --------------------------------------------------------------------------------------

void *tip_block_take(void) {
    uint32_t was = tip_lock();
    tip_block_t *b = tip.free_list;
    if (b) {
        tip.free_list = b->next;
        tip.free--;
    }
    tip_unlock(was);
    return b;
}

void tip_block_give(void *block) {
    tip_block_t *b = block;
    uint32_t was = tip_lock();
    b->next = tip.free_list;
    tip.free_list = b;
    tip.free++;
    tip_unlock(was);
}

// How many parts the shares to send still need, without the free ones
static int32_t missing_parts(void) {
    int32_t missing = 0;
    for (const tip_socket_t *s = tip.sockets; s < tip.sockets + TIP_SOCKETS; s++)
        if (s->state != TIP_LISTENS && s->parts < TIP_SHARE_PARTS)
            missing += TIP_SHARE_PARTS - s->parts;
    return missing - (int32_t)tip.free_parts;
}

// What is there without the radio's, those in use to send, and what these shares need
static int32_t to_share(void) {
    int32_t missing = missing_parts();
    return TIP_BLOCKS - TIP_RADIO - (int32_t)tip.out - (missing > 0 ? (missing + TIP_PARTS - 1) / TIP_PARTS : 0);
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
static int32_t to_receive(const tip_socket_t *me, bool promises) {
    int32_t all = 0;
    for (const tip_socket_t *s = tip.sockets; s < tip.sockets + TIP_SOCKETS; s++) {
        bool counts = promises && (s == me || after(tip.now, s->data_at) < STALE_MS);
        all += most(counts ? promised(s) : s->held, s->state == TIP_LISTENS ? 0 : TIP_SHARE_PACKETS);
    }
    return all;
}

static int32_t spare_packets(const tip_socket_t *s, bool promises) {
    return (TIP_LENT ? TIP_LENT : to_share()) - to_receive(s, promises);
}

uint32_t tip_may_promise(const tip_socket_t *s) {
    uint32_t have = promised(s);
    return have >= TIP_WINDOW ? 0 : least(more(have, TIP_SHARE_PACKETS, spare_packets(s, true)), TIP_WINDOW - have);
}

bool tip_may_hold(const tip_socket_t *s) {
    return s->held < TIP_SHARE_PACKETS || spare_packets(s, false) > 0;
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
#if TIP_LENT
    tip_packet_free(p->packet);
#else
    tip_block_give(p->packet);
#endif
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

// ---- Data to send --------------------------------------------------------------------------------

static bool may_take(const tip_socket_t *s, uint32_t parts) {
    if (s->sending == TIP_SENDING)
        return false;
    if (s->parts + parts <= TIP_SHARE_PARTS)
        return true;
    int32_t blocks = TIP_BLOCKS - TIP_RADIO - (int32_t)tip.out - (TIP_LENT ? 0 : to_receive(NULL, true));
    return more(s->parts, TIP_SHARE_PARTS, TIP_PARTS * blocks - missing_parts()) >= parts;
}

bool tip_may_send(const tip_socket_t *s, uint32_t wanted) {
    return may_take(s, most(1, least((wanted + TIP_PART - 1) / TIP_PART, TIP_PARTS)));
}

static tip_out_t *new_block(void) {
    tip_block_t *b = tip_block_take();  // NULL = the radio has the last ones just now
    tip.out += b != NULL;
    return (tip_out_t *)b;
}

static tip_out_t *new_part(void) {
    uint32_t i = 0, k = 0;
    if (!tip.free_parts) {
        tip_out_t *b = new_block();
        if (!b)
            return NULL;
        tip.free_parts = TIP_PARTS;
        i = (tip_block_t *)b - tip_blocks;
        tip.used_parts[i] = CUT;
    } else
        while (!(tip.used_parts[i] & CUT) || tip.used_parts[i] == (CUT | ALL))
            i++;
    while (tip.used_parts[i] >> k & 1)
        k++;
    tip.used_parts[i] |= 1 << k;
    tip.free_parts--;
    return (tip_out_t *)(tip_blocks[i].bytes + k * TIP_PART_BYTES);
}

static void free_out(tip_out_t *b) {
    uint32_t at = (uint8_t *)b - tip_blocks[0].bytes, i = at / TIP_BLOCK_BYTES;
    if (b->size == TIP_PART) {
        tip.used_parts[i] &= ~(1 << at % TIP_BLOCK_BYTES / TIP_PART_BYTES);
        tip.free_parts++;
        if (tip.used_parts[i] & ALL)
            return;
        tip.used_parts[i] = 0;
        tip.free_parts -= TIP_PARTS;
    }
    tip.out--;
    tip_block_give(&tip_blocks[i]);
}

static uint32_t room_in(const tip_out_t *b) {
    return b->size - b->start - b->bytes;
}

// The first block with room: after it there are only empty ones
static tip_out_t *to_fill(const tip_socket_t *s) {
    tip_out_t *b = s->tx;
    while (b && !room_in(b))
        b = b->next;
    return b;
}

uint8_t *tip_grant(tip_socket_t *s, uint32_t wanted, uint32_t *bytes) {
    bool whole = wanted > TIP_PART && to_share() > (TIP_LENT ? 0 : to_receive(NULL, true)) && may_take(s, TIP_PARTS);
    tip_out_t *b = whole ? new_block() : may_take(s, 1) ? new_part() : NULL, **end = &s->tx;
    if (!b)
        return NULL;
    b->next = NULL;
    b->start = b->bytes = 0;
    *bytes = b->size = whole ? TIP_WHOLE : TIP_PART;
    s->sending++;
    s->parts += whole ? TIP_PARTS : 1;
    while (*end)
        end = &(*end)->next;
    *end = b;
    return b->data;
}

uint8_t *tip_space(tip_socket_t *s, uint32_t *bytes) {
    uint32_t n;
    if (!to_fill(s) && !tip_grant(s, *bytes, &n)) {
        *bytes = 0;
        return NULL;
    }
    tip_out_t *b = to_fill(s);
    *bytes = room_in(b);
    return b->data + b->start + b->bytes;
}

void tip_written(tip_socket_t *s, uint32_t bytes) {
    s->ready += bytes;
    for (tip_out_t *b = to_fill(s); bytes; b = b->next) {
        uint32_t n = least(bytes, room_in(b));
        b->bytes += n;
        bytes -= n;
    }
}

uint8_t *tip_ahead(const tip_socket_t *s, uint32_t at, uint32_t *bytes) {
    tip_out_t *b = to_fill(s);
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
    const tip_out_t *b = s->tx;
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

static void sent_first(tip_socket_t *s) {
    tip_out_t *b = s->tx;
    s->tx = b->next;
    s->sending--;
    s->parts -= b->size == TIP_PART ? 1 : TIP_PARTS;
    free_out(b);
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
    for (tip_out_t *b; (b = s->tx);) {
        uint32_t n = least(bytes, b->bytes);
        b->start += n;
        b->bytes -= n;
        bytes -= n;
        if (b->bytes || (s->lent && b->start < b->size))
            break;
        sent_first(s);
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
        sent_first(s);
    while (s->rx)
        dropped_first(s);
    tip_forget_later(s);
    memset(s, 0, sizeof *s);
}

void tip_start(void) {
    memset(&tip, 0, sizeof tip);
    for (tip_block_t *b = tip_blocks; b < tip_blocks + TIP_BLOCKS; b++)
        tip_block_give(b);
}
