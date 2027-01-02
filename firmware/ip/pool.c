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

enum { STALE_MS = 1000, NO_BYTE_MS = 5000, RECORD_MS = 20000 };
enum { ALL = (1 << TIP_PARTS) - 1, PARTS_BYTES = TIP_PARTS * TIP_PART_BYTES };

_Static_assert(sizeof(tip_block_t) == TIP_BLOCK_BYTES && PARTS_BYTES + sizeof(tip_cut_t) <= TIP_BLOCK_BYTES &&
               sizeof(tip_out_t) <= TIP_PART_BYTES - TIP_PART, "");

// How many more somebody with `have` may take, when `spare` are neither in use nor a part of a share
static uint32_t more(int32_t have, int32_t share, int32_t spare) {
    enum { TIMES = 3 };
    int32_t extra = (TIMES * spare - (have > share ? have - share : 0)) / (TIMES + 1);
    return (have < share ? share - have : 0) + (extra > 0 ? extra : 0);
}

// ---- Blocks --------------------------------------------------------------------------------------

// A virtual board (tests/virtual) ends when somebody uses memory that was given back
#ifndef TIP_UNUSED
#define TIP_UNUSED(memory, bytes, unused) (void)0
#endif

void *tip_block_take(void) {
    uint32_t was = tip_lock();
    tip_block_t *b = tip.free_list;
    if (b) {
        tip.free_list = b->next;
        tip.free--;
        tip.free_least = least(tip.free_least, tip.free);
        TIP_UNUSED(b, sizeof *b, false);
    }
    tip_unlock(was);
    return b;
}

void tip_block_give(void *block) {
    tip_block_t *b = block;
    uint32_t was = tip_lock();
    TIP_UNUSED(b, sizeof *b, true);
    TIP_UNUSED(&b->next, sizeof b->next, false);
    b->next = tip.free_list;
    tip.free_list = b;
    tip.free++;
    tip_unlock(was);
}

void tip_give_back(void *packet) {
#if TIP_LENT
    if ((tip_block_t *)packet < tip.blocks || (tip_block_t *)packet >= tip.blocks + tip.count) {
        tip_packet_free(packet);
        return;
    }
    tip.copies--;
#endif
    tip_block_give(packet);
}

// ---- Records -------------------------------------------------------------------------------------
// A record has blocks of its own, next to the share of its socket. TIP_RECORD of them are always kept for each of
// tip_records() records, and a socket that `owns` has such a set until its record was read. More records at once take from
// the rest. The last block of a record can have the beginning of the next one and stay longer, so it counts for the share as
// well.

#if TIP_RECORD
static uint32_t read_at(const tip_socket_t *s) {
    uint32_t bytes = s->ended;
    for (const tip_piece_t *p = s->rx; p; p = p->next)
        bytes += p->bytes;
    return s->rcv_nxt - bytes;
}

// Blocks with bytes of it. more: the last one has others too, or can still get them
static uint32_t in_record(const tip_socket_t *s, bool *more) {
    uint32_t n = 0, seq = read_at(s);
    const tip_piece_t *p = s->rx, *last = NULL;
    for (; p && after(s->record_end, seq) > 0; seq += p->bytes, last = p, p = p->next)
        n++;
    *more = after(s->record_end, s->rcv_nxt) > 0 || after(seq, s->record_end) > 0 || (!p && last && last->room);
    for (p = s->later; p && after(s->record_end, p->seq) > 0; p = p->next)
        n++;
    return n;
}

static uint32_t own_held(const tip_socket_t *s) {  // without them
    bool more;
    return s->record ? s->held - in_record(s, &more) + more : s->held;
}

// How many records can be complete at the same time, whatever else goes on. No more connections than that have to wait for
// the memory of each other. One always, and of the blocks beyond the fewest every second one: what is kept for records is
// missing in the windows of all, and with 4 blocks to share instead of 17 four connections were 16 times slower
uint32_t tip_records(void) {
    uint32_t n = 1 + (tip.count - TIP_BLOCKS_LEAST) / (2 * TIP_RECORD);
    return least(n, TIP_SOCKETS);
}

static int32_t for_records(void) {
    int32_t n = TIP_RECORD * tip_records();
    for (const tip_socket_t *s = tip.sockets; s < tip.sockets + TIP_SOCKETS; s++)
        n += s->owns ? 0 : s->record;
    return n;
}

uint32_t tip_record_end(const tip_socket_t *s) {
    return s->record && after(s->record_end, s->rcv_nxt) > 0 ? s->record_end : s->rcv_nxt;
}

static void record_over(tip_socket_t *s) {
    s->record = 0;
    tip.owners -= s->owns;
    s->owns = false;
}
#else
static uint32_t own_held(const tip_socket_t *s) {
    return s->held;
}

static int32_t for_records(void) {
    return 0;
}

uint32_t tip_record_end(const tip_socket_t *s) {
    return s->rcv_nxt;
}

static void record_over(tip_socket_t *s) {
    (void)s;
}
#endif

// ---- What there is -------------------------------------------------------------------------------

// How many parts the shares to send still need, without the free ones
static int32_t missing_parts(void) {
    int32_t missing = 0;
    for (const tip_socket_t *s = tip.sockets; s < tip.sockets + TIP_SOCKETS; s++)
        if (s->state != TIP_LISTENS && s->parts < TIP_SHARE_PARTS)
            missing += TIP_SHARE_PARTS - s->parts;
    return missing - (int32_t)tip.free_parts;
}

// What is there without the radio's, those in use to send, and what is kept for records
static int32_t there(void) {
    return tip.count - TIP_RADIO - (int32_t)tip.out - for_records() - (TIP_LENT ? tip.copies : tip.answers_waiting);
}

// And without what these shares need
static int32_t to_share(void) {
    int32_t missing = missing_parts();
    return there() - (missing > 0 ? (missing + TIP_PARTS - 1) / TIP_PARTS : 0);
}

// ---- Received packets ----------------------------------------------------------------------------

// What it holds, and may still have to hold because its window says so
static uint32_t promised(const tip_socket_t *s) {
    if (s->state < TIP_CONNECTS || s->state > TIP_OPEN || s->ended)
        return own_held(s);
    uint32_t from = tip_record_end(s), later = 0;
    uint32_t window = after(s->rcv_adv, from) > 0 ? (s->rcv_adv - from + TIP_MSS - 1) / TIP_MSS : 0;
    for (const tip_piece_t *p = s->later; p; p = p->next)
        later += after(p->seq, from) >= 0;
    return own_held(s) - later + most(window, later);
}

// Who has sent nothing for a while will hardly fill its window now, so its promise does not keep memory from others. If
// it does all the same, and there is no memory, its data gets lost and it sends it again
static int32_t to_receive(const tip_socket_t *me, bool promises) {
    int32_t all = 0;
    for (const tip_socket_t *s = tip.sockets; s < tip.sockets + TIP_SOCKETS; s++) {
        bool counts = promises && (s == me || after(tip.now, s->data_at) < STALE_MS);
        all += most(counts ? promised(s) : own_held(s), s->state == TIP_LISTENS ? 0 : TIP_SHARE_PACKETS);
    }
    for (const tip_half_t *p = tip.half; p < tip.half + TIP_HALF_OPEN; p++)
        all += p->request != NULL;
    return all;
}

static int32_t spare_packets(const tip_socket_t *s, bool promises) {
    return (TIP_LENT ? TIP_LENT - tip.answers_waiting : to_share()) - to_receive(s, promises);
}

bool tip_may_wait(void) {
    return spare_packets(NULL, true) > 0;
}

uint32_t tip_may_promise(const tip_socket_t *s) {
    uint32_t have = promised(s);
    return have >= TIP_WINDOW ? 0 : least(more(have, TIP_SHARE_PACKETS, spare_packets(s, true)), TIP_WINDOW - have);
}

bool tip_may_join(const tip_socket_t *s, uint32_t seq) {
    return after(tip_record_end(s), seq) > 0 || own_held(s) <= TIP_SHARE_PACKETS || spare_packets(s, false) >= 0;
}

bool tip_may_hold(const tip_socket_t *s, uint32_t seq) {
#if TIP_RECORD
    bool more;
    if (s->record && after(s->record_end, seq) > 0) {
        if (in_record(s, &more) < s->record)
            return true;
        // The end of the record can go into the last block. Then only what comes after it needs this one
        if (seq != s->rcv_nxt || !s->rx || tip_last(s)->room < s->record_end - seq)
            return false;
    }
#endif
    // After a gap each one can be a byte alone. In order they fill their blocks, so there the window is the limit
    return own_held(s) < TIP_SHARE_PACKETS || ((seq == s->rcv_nxt || own_held(s) < TIP_WINDOW) && spare_packets(s, false) > 0);
}

tip_piece_t *tip_keep_request(tip_in_t *in) {
#if TIP_LENT
    // Where the memory of a lent packet ends is not known, so the next segments could not fill up a short one
    tip_block_t *b = in->bytes < TIP_MSS && tip.copies < TIP_WINDOW && to_share() > 0 ? tip_block_take() : NULL;
    if (b) {
        tip_piece_t *p = (tip_piece_t *)b;
        *p = (tip_piece_t){.packet = b, .start = sizeof *p, .bytes = in->bytes, .room = TIP_BLOCK_BYTES - sizeof *p - in->bytes};
        memcpy(p + 1, in->data, in->bytes);
        tip.copies++;
        tip.held++;
        return p;
    }
#endif
    _Static_assert(sizeof(tip_piece_t) + _Alignof(tip_piece_t) - 2 <= TIP_UDP_HEADERS, "it must fit over the headers");
    uintptr_t at = ((uintptr_t)in->frame + _Alignof(tip_piece_t) - 1) & ~(uintptr_t)(_Alignof(tip_piece_t) - 1);
    tip_piece_t *p = (tip_piece_t *)at;
    *p = (tip_piece_t){.packet = in->packet, .start = in->data - (uint8_t *)at, .bytes = in->bytes, .room = in->room};
    in->kept = true;
    tip.held++;
    return p;
}

tip_piece_t *tip_keep(tip_socket_t *s, tip_in_t *in) {
    s->held++;
    return tip_keep_request(in);
}

void tip_drop_request(tip_piece_t *p) {
    if (!p)
        return;
    tip.held--;
    tip_give_back(p->packet);
}

tip_piece_t *tip_last(const tip_socket_t *s) {
    tip_piece_t *p = s->rx;
    while (p && p->next)
        p = p->next;
    return p;
}

// At most so many bytes of p go to the end of the block before it
static void fill(tip_piece_t *last, tip_piece_t *p, uint32_t bytes) {
    uint32_t n = least(least(last->room, p->bytes), bytes);
    memcpy(tip_piece_data(last) + last->bytes, tip_piece_data(p), n);
    last->bytes += n;
    last->room -= n;
    p->start += n;
    p->bytes -= n;
    if (p->bytes && p->bytes + p->room < TIP_MSS) {  // else the room at its start is lost, and a record needs more blocks
        memmove(p + 1, tip_piece_data(p), p->bytes);
        p->room += p->start - sizeof *p;
        p->start = sizeof *p;
    }
}

void tip_join(tip_socket_t *s, tip_piece_t *p) {
    tip_piece_t *last = tip_last(s);
    // Each one is filled with at least a full segment, so what the window allows has its memory, whatever the size of the
    // segments. A record has to fill them to their end
    uint32_t record = tip_record_end(s) - s->rcv_nxt;
    if (last && s->state != TIP_DATAGRAMS && (record || last->bytes < TIP_MSS)) {
        fill(last, p, most(record, TIP_MSS - least(last->bytes, TIP_MSS)));
        if (!p->bytes) {
            tip_drop(s, p);
            return;
        }
    }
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
    tip_give_back(p->packet);
}

// The one that is the last to be needed makes room for data that can be used now
bool tip_drop_latest(tip_socket_t *s) {
    tip_piece_t **p = &s->later;
    if (!*p)
        return false;
    while ((*p)->next)
        p = &(*p)->next;
    tip_drop(s, *p);
    *p = NULL;
    return true;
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
#if TIP_RECORD
    if (s->record && after(read_at(s), s->record_end) >= 0)
        record_over(s);
#endif
}

void tip_read_datagram(tip_socket_t *s) {
    dropped_first(s);
}

// ---- Waiting for a record ------------------------------------------------------------------------

#if TIP_RECORD
// The first and the last block may have only a byte of it, all others are full
_Static_assert(!TIP_LENT && TIP_RECORD >= (TIP_RECORD_MOST + TIP_MSS - 1) / TIP_MSS + 1, "");

static const tip_socket_t *first_in_line(void) {
    const tip_socket_t *first = NULL;
    for (const tip_socket_t *s = tip.sockets; s < tip.sockets + TIP_SOCKETS; s++)
        if (s->turn && (!first || after(first->turn, s->turn) > 0))
            first = s;
    return first;
}

static void pack(tip_socket_t *s) {
    for (tip_piece_t *p = s->rx, *next; p && (next = p->next);) {
        fill(p, next, next->bytes);
        if (next->bytes) {
            p = next;
            continue;
        }
        p->next = next->next;
        tip_drop(s, next);
    }
}

bool tip_expect(tip_socket_t *s, uint32_t bytes) {
    uint32_t end = read_at(s) + bytes;
    if (s->record)
        return true;
    if (s->ended || after(end, s->rcv_nxt) <= 0) {
        s->turn = 0;
        return true;
    }
    if (!s->turn) {
        s->turn = ++tip.turns ? tip.turns : ++tip.turns;
        s->asked_at = tip.now;
    }
    if (first_in_line() != s)
        return false;
    pack(s);
    uint32_t left = end - s->rcv_nxt, room = s->rx ? tip_last(s)->room : 0;
    uint32_t blocks = s->held + (left > room ? (left - room + TIP_MSS - 1) / TIP_MSS : 0);
    if (tip.owners < tip_records())
        s->owns = true;
    else if (spare_packets(s, true) < (int32_t)blocks)
        return false;
    tip.owners += s->owns;
    s->record = s->owns ? TIP_RECORD : blocks;
    s->record_end = end;
    s->proved = false;
    s->turn = 0;
    s->granted_at = s->new_at = tip.now;
    bool more;
    while (in_record(s, &more) > s->record)  // segments after a gap
        tip_drop_latest(s);
    if (after(end, s->rcv_adv) > 0) {
        s->rcv_adv = end;
        s->ack_now = true;
    }
    return true;
}

void tip_proved(tip_socket_t *s) {
    s->proved = true;
}

void tip_expect_over(tip_socket_t *s) {
    s->turn = 0;
    if (!s->record || s->proved)
        return;
    while (s->rx)
        dropped_first(s);
    record_over(s);
}

bool tip_stalls(const tip_socket_t *s) {
    const tip_socket_t *first = first_in_line();
    if (!s->record || s->proved || !first)
        return false;
    int32_t waits = after(tip.now, first->asked_at);
    return (waits >= NO_BYTE_MS && after(tip.now, s->new_at) >= NO_BYTE_MS) ||
           (waits >= RECORD_MS && after(tip.now, s->granted_at) >= RECORD_MS);
}

bool tip_starves(const tip_socket_t *s) {
    bool any = false;
    for (const tip_socket_t *o = tip.sockets; o < tip.sockets + TIP_SOCKETS; o++) {
        if (o->record && !o->proved)
            return false;
        any |= o->record;
    }
    return s->turn && any;
}
#else
void tip_expect_over(tip_socket_t *s) {
    (void)s;
}
#endif

// ---- Data to send --------------------------------------------------------------------------------

static bool may_take(const tip_socket_t *s, uint32_t parts) {
    if (s->sending == TIP_SENDING)
        return false;
    int32_t blocks = there() - (TIP_LENT ? 0 : to_receive(NULL, true));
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
    if (!tip.cut) {
        uint8_t *b = (uint8_t *)new_block();
        if (!b)
            return NULL;
        tip.cut = (tip_cut_t *)(b + PARTS_BYTES);
        *tip.cut = (tip_cut_t){0};
        tip.free_parts = TIP_PARTS;
        TIP_UNUSED(b, PARTS_BYTES, true);
    }
    tip_cut_t *c = tip.cut;
    uint32_t k = 0;
    while (c->used >> k & 1)
        k++;
    c->used |= 1 << k;
    tip.free_parts--;
    if (c->used == ALL)
        tip.cut = c->next;
    uint8_t *part = (uint8_t *)c - PARTS_BYTES + k * TIP_PART_BYTES;
    TIP_UNUSED(part, TIP_PART_BYTES, false);
    return (tip_out_t *)part;
}

static void free_out(tip_out_t *b) {
    uint32_t at = (uint8_t *)b - tip.blocks[0].bytes;
    tip_block_t *block = &tip.blocks[at / TIP_BLOCK_BYTES];
    if (b->size == TIP_PART) {
        tip_cut_t *c = (tip_cut_t *)(block->bytes + PARTS_BYTES), **in = &tip.cut;
        if (c->used == ALL)
            c->next = tip.cut, tip.cut = c;
        c->used &= ~(1 << at % TIP_BLOCK_BYTES / TIP_PART_BYTES);
        TIP_UNUSED(b, TIP_PART_BYTES, true);
        tip.free_parts++;
        if (c->used)
            return;
        while (*in != c)
            in = &(*in)->next;
        *in = c->next;
        tip.free_parts -= TIP_PARTS;
    }
    tip.out--;
    tip_block_give(block);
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
    record_over(s);
    memset(s, 0, sizeof *s);
}

void tip_start(tip_block_t *blocks, uint32_t count) {
    memset(&tip, 0, sizeof tip);
    tip.blocks = blocks;
    tip.count = tip.free_least = count;
    while (count)  // the first ones are used first
        tip_block_give(&blocks[--count]);
}
