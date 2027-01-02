// SPDX-License-Identifier: MIT
// TCP, see tcpip.h. RFC 9293 with RFC 5681, 6298, 6528, 6582, 5827 and 5961; docs/tcpip.md tells where it differs.
//
// There is no list of segments: a socket has its data in blocks and three positions in it, una <= nxt <= max, and each
// segment is cut when it is sent, also the second time. SYN and FIN are positions too: una starts at our SYN, and our
// FIN is at `ready` when end_wanted is set.
#include <string.h>
#include "tcpip.h"

enum { FIN = 1, SYN = 2, RST = 4, PSH = 8, ACK = 16 };
enum {
    RTO_FIRST_MS = 1000,     // RFC 6298
    RTO_LEAST_MS = 200,      // on top of the round trip. The RFC wants a second, see "Waiting for an acknowledgement"
    RTO_MOST_MS = 60000,
    PROBE_MOST_MS = 10000,   // between two probes of a closed window
    GIVE_UP_MS = 100000,     // no progress. RFC 9293 wants at least 100 s
    CONNECT_MS = 18000,
    ACK_MS = 40,             // an ACK waits so long for another reason to send something
    READ_MS = 5,             // and that for two segments so long for the program: the larger window goes out with it
    CHALLENGE_MS = 500,      // between two answers to segments that may be forged
    KEEPALIVE_MS = 7200000,
    KEEPALIVE_AGAIN_MS = 75000,
    KEEPALIVE_TRIES = 9,
    HALF_TRIES = 5,
    PATIENCE_MS = 60000,     // a client does not wait longer than that for a socket
    OPEN_MS = 200,           // then it hears again that it has one, after 400 ms once more ...
    OPEN_TRIES = 7,
    COOKIE_MS = 16000,       // they are valid for one to two times as long
    COOKIE_KNOWN = 8,        // and known as ours, but too old, for so many times
    WAIT_MS = 60000,         // TIME-WAIT, and how long their FIN may take after tip_close()
    FIRST_WINDOW = 2 * TIP_MSS,  // with less the other side cuts its segments in half, and that for as long as it lasts
    MSS_DEFAULT = 536,
    MSS_LEAST = 64,
    TTL = 64,
};

static uint32_t in_flight(const tip_socket_t *s) {
    return s->nxt - s->una;
}

static bool syn_open(const tip_socket_t *s) {  // ours is not acknowledged
    return s->state == TIP_CONNECTS || s->state == TIP_ANSWERS;
}

// Where a segment without data belongs. After the timer nxt is back at una, and the other side may be far beyond that: it
// would ignore the ACK in such an old segment. When both sides did that, they would never get out of it. Into a closed
// window there was at most a probe, which is not taken
static uint32_t empty_seq(const tip_socket_t *s) {
    return s->wnd ? s->max : s->nxt;
}

// ---- Sending -------------------------------------------------------------------------------------

typedef struct {
    uint32_t seq, ack, flags, window;
    const tip_socket_t *from;  // whose data, from this position on
    uint32_t at, bytes;
} segment_t;

// mac NULL = the next hop. False = not now
static bool transmit(const tip_ends_t *e, const uint8_t *mac, const segment_t *g) {
    if (!mac && tip_mac(e->net, e->to_ip, &mac) != TIP_SENT)
        return false;
    uint32_t options = g->flags & SYN ? 4 : 0, bytes = sizeof(tcp_t) + options + g->bytes;
    tcp_t *h = (tcp_t *)tip_ip_new(bytes);
    if (!h)
        return false;
    *h = (tcp_t){swap16(e->port), swap16(e->to_port), swap32(g->seq), swap32(g->ack), (sizeof *h + options) * 4,
                 g->flags, swap16(g->window)};
    uint8_t *data = (uint8_t *)(h + 1);
    if (options) {
        const uint8_t mss[4] = {2, 4, TIP_MSS >> 8, TIP_MSS & 255};
        memcpy(data, mss, sizeof mss);
    }
    if (g->bytes)
        tip_copy_out(g->from, g->at, data + options, g->bytes);
    h->sum = tip_sum_end(tip_sum(tip_sum_ends(e, IP_TCP, bytes), h, bytes));
    tip_ip_send(e, mac, IP_TCP, bytes, TTL);  // a frame that got lost here is like one lost on the air
    return true;
}

// The window only grows, and only in steps that are worth a segment of the other side
static bool widen(tip_socket_t *s, uint32_t least_step) {
    uint32_t from = tip_record_end(s), now = after(s->rcv_adv, from) > 0 ? s->rcv_adv - from : 0;
    uint32_t packets = tip_may_promise(s), end = from + ((now + TIP_MSS - 1) / TIP_MSS + packets) * TIP_MSS;
    int32_t step = after(end, s->rcv_adv);
    if (!packets || step < (int32_t)least_step)  // without one more there is nothing to round up
        return false;
    // Whole segments from the last edge. An edge within a segment splits it in two, and all that follow if the next edge is
    // counted from what has come by then
    s->rcv_adv = after(from, s->rcv_adv) > 0 ? end : s->rcv_adv + step / TIP_MSS * TIP_MSS;
    return true;
}

// `bytes` of data from seq on. The flags SYN and FIN are for the caller
static bool send(tip_socket_t *s, uint32_t seq, uint32_t bytes, uint32_t flags) {
    if (s->state != TIP_CONNECTS) {
        flags |= ACK;
        if (!s->ended)
            widen(s, 1);
    }
    segment_t g = {seq, s->rcv_nxt, flags, s->rcv_adv - s->rcv_nxt, s, seq - s->una, bytes};
    if (!transmit(&s->ends, NULL, &g))
        return false;
    s->ack_now = false;
    s->unacked = 0;
    s->unused &= !bytes && !(flags & FIN);
    uint32_t end = seq + bytes + (flags & (SYN | FIN) ? 1 : 0);
    if (after(end, s->max) > 0) {
        if (!s->timed) {
            s->timed = true;
            s->timed_seq = end;
            s->timed_at = tip.now;
        }
        s->max = end;
    } else if (end != seq)
        s->timed = false;  // its ACK could be for either one
    return true;
}

static uint32_t rto(const tip_socket_t *s) {
    return least((uint32_t)s->rto << s->tries, s->wnd || syn_open(s) ? RTO_MOST_MS : PROBE_MOST_MS);
}

static void start_timer(tip_socket_t *s) {
    s->timer = tip.now + rto(s);
    s->counts = true;
}

static bool sent_end(const tip_socket_t *s) {  // nxt is behind our FIN
    return s->end_acked || after(s->nxt, s->ready) > 0;
}

// The next segment from nxt on, if it is worth it. force = also a small one, or one byte into a closed window
static bool send_next(tip_socket_t *s, bool force) {
    if (sent_end(s))
        return false;
    uint32_t window = force ? most(s->wnd, 1) : least(s->wnd, s->cwnd);
    int32_t room = after(s->una + window, s->nxt);
    uint32_t left = s->ready - s->nxt;
    if (room <= 0)
        return false;
    uint32_t n = least(least(left, room), s->mss);
    bool last = n == left, end = last && s->end_wanted && (uint32_t)room > n;
    if (!n && !end)
        return false;
    // RFC 1122, 4.2.3.4: a full segment, the last data and nothing on its way (Nagle), or half of the largest window
    bool now = last && !s->more && (s->nodelay || s->hurries || s->nxt == s->una);
    if (!force && n < s->mss && !end && !now && n < s->wnd_max / 2u)
        return false;
    if (!send(s, s->nxt, n, (last && n ? PSH : 0) | (end ? FIN : 0)))
        return false;
    if (s->wnd)
        s->nxt += n + end;  // a probe may have to be sent again
    return true;
}

static void send_all(tip_socket_t *s) {
    while (send_next(s, false)) {
        s->probed = false;
        s->counts = false;
    }
    bool open = s->una != s->ready || (s->end_wanted && !s->end_acked);
    bool waits = s->more && !s->end_wanted && s->nxt == s->una && s->ready - s->nxt < least(s->mss, s->wnd + 1u);
    if (!open || waits)
        s->counts = false;
    else if (!s->counts) {
        // A lost last segment gets no further ones that would show the loss. It goes out once more before the timer,
        // which waits long (the idea is from RFC 8985, 7.2)
        start_timer(s);
        if (in_flight(s) > s->mss && s->rtt && !s->tries && !s->probed && !s->recovers)
            s->timer = tip.now + least(rto(s), s->rtt / 8 * 2 + s->rtt_var + 10);
        if (!s->tries)
            s->stuck_at = tip.now;
    }
}

// ---- The end -------------------------------------------------------------------------------------

static void over(tip_socket_t *s, tip_error_t error) {
    if (s->closed) {
        tip_forget(s);
        return;
    }
    tip_forget_later(s);
    tip_expect_over(s);
    s->inserted = 0;
    while (s->tx && (s->tx->bytes || !s->lent))  // whoever writes into the others does not know yet
        tip_sent_bytes(s, s->tx->bytes);
    s->counts = false;
    s->state = TIP_OVER;
    s->error = error;
}

static void send_reset(tip_socket_t *s) {
    segment_t g = {empty_seq(s), s->rcv_nxt, RST | ACK};
    transmit(&s->ends, NULL, &g);
}

void tip_abort(tip_socket_t *s) {
    if (s->state == TIP_OPEN || s->state == TIP_ANSWERS)
        send_reset(s);
    tip_forget(s);
}

void tip_break(tip_socket_t *s) {
    if (s->state == TIP_OPEN || s->state == TIP_ANSWERS)
        send_reset(s);
    over(s, TIP_RESET);
}

static void remember(const tip_socket_t *s) {
    tip_wait_t *old = tip.waits;
    for (tip_wait_t *w = tip.waits; w < tip.waits + TIP_WAITS; w++)  // a free one, or the oldest
        if (old->ends.to_port && (!w->ends.to_port || after(old->at, w->at) > 0))
            old = w;
    *old = (tip_wait_t){s->ends, s->ended, s->nxt, s->rcv_nxt, tip.now};
}

// Both sides have ended, or ours has and nobody is interested in the rest. The socket is not needed any more
static void maybe_over(tip_socket_t *s) {
    if (!s->end_acked || !(s->ended || s->closed) || s->ack_now)
        return;
    if (s->first_end || !s->ended || tip.cookies)  // a late copy of his first segment must not open it again
        remember(s);
    over(s, TIP_OK);
}

void tip_end(tip_socket_t *s) {
    if (!s->end_wanted)
        s->first_end = !s->ended;
    s->end_wanted = true;
}

void tip_close(tip_socket_t *s) {
    bool unread = s->rx || s->later;  // the other side has to know that this got lost, RFC 2525, 2.17
    if (s->state < TIP_ANSWERS || s->state == TIP_OVER || unread)
        tip_abort(s);
    else {
        s->closed = true;
        tip_end(s);
    }
}

// ---- Acknowledgements ----------------------------------------------------------------------------

static void measured(tip_socket_t *s, int32_t ms) {  // RFC 6298, rtt is in 1/8 and rtt_var in 1/4 ms
    ms = ms < 1 ? 1 : ms > 8000 ? 8000 : ms;
    if (!s->rtt) {
        s->rtt = ms * 8;
        s->rtt_var = ms * 2;
    } else {
        int32_t off = ms - s->rtt / 8;
        s->rtt += off;
        s->rtt_var += (off < 0 ? -off : off) - s->rtt_var / 4;
    }
    s->rto = s->rtt / 8 + most(s->rtt_var, RTO_LEAST_MS);
}

static void resend_first(tip_socket_t *s) {
    uint32_t left = s->ready - s->una, n = least(left, s->mss);
    bool end = n == left && after(s->max, s->ready) > 0;
    if (send(s, s->una, n, end ? FIN : 0))
        tip.fast++;
    s->nxt = after(s->nxt, s->una + n + end) > 0 ? s->nxt : s->una + n + end;
}

// RFC 3390: what a new connection may send at once
static uint32_t first_flight(const tip_socket_t *s) {
    return least(4 * s->mss, most(2 * s->mss, 4380));
}

// RFC 5681 goes down to two segments. But we never have more than a few on their way, and a new connection in place of
// this one could send its first flight at once too
static void halve(tip_socket_t *s) {
    s->ssthresh = most(in_flight(s) / 2, first_flight(s));
}

static void acknowledged(tip_socket_t *s, uint32_t ack) {
    uint32_t n = ack - s->una;
    if (s->timed && after(ack, s->timed_seq) >= 0) {
        measured(s, after(tip.now, s->timed_at));
        s->timed = false;
    }
    if (after(ack, s->ready) > 0)
        s->end_acked = true;
    tip_sent_bytes(s, n - s->end_acked);
    s->una = ack;
    if (s->end_acked)
        s->ready = ack;  // so that una <= ready stays true
    if (after(s->una, s->nxt) > 0)
        s->nxt = s->una;
    s->dup_acks = s->tries = 0;
    s->counts = s->probed = false;
    if (!s->recovers)
        s->cwnd += s->cwnd < s->ssthresh ? least(n, s->mss) : most(s->mss * s->mss / s->cwnd, 1);
    else if (after(ack, s->recover) >= 0) {
        s->cwnd = s->ssthresh;
        s->recovers = false;
    } else {  // RFC 6582: the next one is lost too
        s->cwnd = most(s->cwnd - least(n, s->cwnd) + s->mss, s->mss);
        resend_first(s);
    }
    s->cwnd = least(s->cwnd, 65535);
}

// Later segments arrive, but the first is missing. RFC 5681, with RFC 5827 for few segments on their way
static void repeated(tip_socket_t *s) {
    if (s->recovers) {
        s->cwnd += s->mss;
        return;
    }
    if (after(s->una, s->recover) < 0)  // from before the timer ran out
        return;
    // After the probe one is enough: what is missing was sent a round trip before it, so it is not only late
    uint32_t segments = (in_flight(s) + s->mss - 1) / s->mss, enough = s->probed ? 1 : 3;
    if (++s->dup_acks < 3) {  // RFC 3042: a new segment for each
        uint32_t was = s->cwnd, nxt = s->nxt;
        s->cwnd += s->dup_acks * s->mss;
        send_next(s, false);
        s->cwnd = was;
        // There will be no third one. And his ACK for the data before the gap can have waited for the first segment behind
        // it, so one more is missing than in RFC 5827
        if (segments > 1 && segments <= 4 && s->nxt == nxt)
            enough = least(enough, most(segments, 3) - 2);
    }
    if (s->dup_acks < enough)
        return;
    halve(s);
    s->recover = s->max;
    s->recovers = true;
    s->cwnd = s->ssthresh + 3 * s->mss;
    resend_first(s);
    s->counts = false;
}

// ---- Received segments ---------------------------------------------------------------------------

static void answer_reset(const tip_ends_t *e, const uint8_t *mac, const tcp_t *h, uint32_t length) {
    if (h->flags & RST)
        return;
    segment_t g = {.flags = RST | ACK, .ack = swap32(h->seq) + length};
    if (h->flags & ACK)
        g = (segment_t){.flags = RST, .seq = swap32(h->ack)};
    transmit(e, mac, &g);
}

// For segments that do not fit to the connection. Only a real peer can use the answer, and a flood gets few of them
static void challenge(tip_socket_t *s) {
    if (after(tip.now, s->challenge_at) < CHALLENGE_MS)
        return;
    s->challenge_at = tip.now;
    s->ack_now = true;
}

static uint32_t mss_of(const tcp_t *h, uint32_t header_bytes) {
    const uint8_t *o = (const uint8_t *)(h + 1), *end = (const uint8_t *)h + header_bytes;
    uint32_t mss = MSS_DEFAULT;
    while (o < end && *o) {
        if (*o == 1) {
            o++;
            continue;
        }
        if (end - o < 2 || o[1] < 2 || o[1] > end - o)
            break;
        if (o[0] == 2 && o[1] == 4)
            mss = o[2] << 8 | o[3];
        o += o[1];
    }
    return least(most(mss, MSS_LEAST), TIP_MSS);
}

static void begin(tip_socket_t *s, uint32_t iss) {
    s->una = s->nxt = s->max = s->recover = iss;
    s->rto = RTO_FIRST_MS;
    s->stuck_at = s->heard_at = s->data_at = tip.now;
    s->challenge_at = tip.now - CHALLENGE_MS;
}

// What our SYN said, before we knew how much there is. It can be more than the share: when all packets are in use, the
// second segment gets lost
static void first_window(tip_socket_t *s, uint32_t rcv_nxt) {
    s->rcv_nxt = rcv_nxt;
    s->rcv_adv = rcv_nxt + FIRST_WINDOW;
}

static void their_window(tip_socket_t *s, const tcp_t *h) {
    s->wnd = swap16(h->window);
    s->wnd_max = most(s->wnd_max, s->wnd);
    s->wl1 = swap32(h->seq);
    s->wl2 = swap32(h->ack);
}

static void opened(tip_socket_t *s) {  // una is behind our SYN now
    s->state = TIP_OPEN;
    s->tries = 0;
    s->counts = false;
    s->stuck_at = s->heard_at = tip.now;
    s->cwnd = first_flight(s);
    s->ssthresh = 65535;
}

static bool has_room(tip_socket_t *s, uint32_t seq) {
    while (!tip_may_hold(s, seq))
        if (!tip_drop_latest(s))
            return false;
    return true;
}

static void fills_gap(tip_socket_t *s) {
    for (tip_piece_t *p; (p = s->later) && after(p->seq, s->rcv_nxt) <= 0;) {
        uint32_t old = s->rcv_nxt - p->seq;
        s->later = p->next;
        if (old >= p->bytes || !tip_may_join(s, s->rcv_nxt)) {
            tip_drop(s, p);
            continue;
        }
        p->start += old;
        p->bytes -= old;
        uint32_t bytes = p->bytes;
        tip_join(s, p);
        s->rcv_nxt += bytes;
    }
}

// Small ones share a packet. last: what comes right before it, or NULL
static bool shares(tip_piece_t *last, const tip_in_t *in) {
    if (!last || last->room < in->bytes)
        return false;
    memcpy(tip_piece_data(last) + last->bytes, in->data, in->bytes);
    last->bytes += in->bytes;
    last->room -= in->bytes;
    return true;
}

static bool after_gap(tip_socket_t *s, uint32_t seq, tip_in_t *in) {
    tip_piece_t **at = &s->later, *before = NULL;
    for (; *at && after(seq, (*at)->seq) > 0; at = &(*at)->next)
        before = *at;
    if (*at && (*at)->seq == seq && (*at)->bytes >= in->bytes)
        return false;
    if (before && before->seq + before->bytes == seq && shares(before, in))
        return false;
    if (!tip_may_hold(s, seq)) {
        tip.no_room++;
        return false;
    }
    tip_piece_t *p = tip_keep(s, in);
    p->seq = seq;
    p->next = *at;
    *at = p;
    return in->kept;
}

// Data within the window. True = the packet is kept
static bool data_in(tip_socket_t *s, uint32_t seq, tip_in_t *in) {
    s->data_at = tip.now;
    if (seq != s->rcv_nxt) {
        s->ack_now = true;  // tells them what is missing
        return after_gap(s, seq, in);
    }
    if (!shares(tip_last(s), in)) {
        if (!has_room(s, seq)) {
            tip.no_room++;
            s->ack_now = true;
            return false;
        }
        tip_join(s, tip_keep(s, in));
    }
    s->rcv_nxt += in->bytes;
#if TIP_RECORD
    s->new_at = tip.now;
#endif
    if (s->later)
        s->ack_now = true;
    fills_gap(s);
    if (!s->unacked)
        s->ack_at = tip.now + ACK_MS;
    s->unacked = least(s->unacked + in->bytes, 65535);
    uint32_t window = s->rcv_adv - s->rcv_nxt;
    bool two = s->unacked >= 2 * s->mss;
    if (window < TIP_MSS || (two && window < 2 * TIP_MSS))  // they cannot send two more
        s->ack_now = true;
    else if (two && after(s->ack_at, tip.now) > READ_MS)
        s->ack_at = tip.now + READ_MS;
    return in->kept;
}

static void answered(tip_socket_t *s, const tip_ends_t *e, const uint8_t *mac, const tcp_t *h, uint32_t header_bytes,
                     uint32_t length) {  // in SYN-SENT
    uint32_t ack = swap32(h->ack);
    bool acks = h->flags & ACK;
    if (acks && ack != s->max) {
        answer_reset(e, mac, h, length);
        return;
    }
    if (h->flags & RST) {
        if (acks && ack != s->una)
            over(s, TIP_REFUSED);
        return;
    }
    if (!(h->flags & SYN) || (acks && s->max == s->una))
        return;
    first_window(s, swap32(h->seq) + 1);
    s->mss = mss_of(h, header_bytes);
    their_window(s, h);
    if (acks) {
        if (s->timed)
            measured(s, after(tip.now, s->timed_at));
        s->timed = false;
        s->una = s->nxt = ack;
        opened(s);
        s->ack_now = true;
    } else {  // both at once. Our SYN goes again, now with an ACK
        s->state = TIP_ANSWERS;
        s->counts = false;
        s->nxt = s->una;
    }
}

static bool connection_in(tip_socket_t *s, const tip_ends_t *e, const tcp_t *h, tip_in_t *in) {
    const uint8_t *mac = ((ethernet_t *)in->frame)->from;
    uint32_t seq = swap32(h->seq), ack = swap32(h->ack), flags = h->flags;
    uint32_t length = in->bytes + !!(flags & SYN) + !!(flags & FIN);
    // 1. Is it in the window? What is not is cut off. One right behind the window is fine when it has no data: it comes
    // from a peer that has filled the window
    int32_t old = after(s->rcv_nxt, seq);
    if (after(seq, s->rcv_adv) > 0 || (old > 0 && old >= (int32_t)length)) {
        if (flags & RST)
            return false;
        if (length)
            s->ack_now = true;  // our last ACK got lost, or it is a probe
        else
            challenge(s);
        // Its ACK can still be news, when a probe was taken and the answer got lost, on both sides
        if (s->state == TIP_OPEN && (flags & (SYN | ACK)) == ACK && old > 0 && old <= 65535 && after(ack, s->una) > 0 &&
            after(ack, s->max) <= 0)
            acknowledged(s, ack);
        return false;
    }
    // 2. RFC 5961: a reset and a SYN have to prove that they are real
    if (flags & RST) {
        if (!old)
            over(s, s->state == TIP_ANSWERS ? TIP_REFUSED : TIP_RESET);
        else
            challenge(s);
        return false;
    }
    if (flags & SYN) {
        challenge(s);
        return false;
    }
    if (!(flags & ACK))
        return false;
    if (old > 0) {
        uint32_t cut = least(old, in->bytes);
        in->data += cut;
        in->bytes -= cut;
        seq = s->rcv_nxt;
        s->ack_now = true;
    }
    // 3. What it acknowledges
    if (s->state == TIP_ANSWERS) {
        if (ack != s->max || s->max == s->una) {
            answer_reset(e, mac, h, length);
            return false;
        }
        s->una = s->nxt = ack;
        their_window(s, h);
        opened(s);
    }
    if (after(ack, s->max) > 0 || after(s->una, ack) > s->wnd_max) {
        challenge(s);
        return false;
    }
    s->heard_at = tip.now;
    bool same = !in->bytes && !(flags & FIN) && swap16(h->window) == s->wnd;
    if (after(ack, s->una) > 0)
        acknowledged(s, ack);
    else if (ack == s->una && same && in_flight(s) && s->wnd)
        repeated(s);
    if (after(ack, s->una) >= 0 && (after(seq, s->wl1) > 0 || (seq == s->wl1 && after(ack, s->wl2) >= 0))) {
        bool was_closed = !s->wnd;
        their_window(s, h);
        if (was_closed) {
            s->stuck_at = tip.now;  // somebody is there
            if (s->wnd) {
                s->tries = 0;
                s->counts = false;
            }
        }
    }
    // 4. Data
    s->unused &= !length;
    bool kept = false;
    if (flags & FIN && !s->end_known && after(seq + in->bytes, s->rcv_adv) <= 0) {
        s->end_known = true;
        s->end_at = seq + in->bytes;
    }
    if (in->bytes && s->closed) {  // nobody is interested any more
        tip_abort(s);
        return false;
    }
    int32_t fits = after(s->end_known ? s->end_at : s->rcv_adv, seq);
    if (in->bytes && (int32_t)in->bytes > fits) {
        uint32_t cut = in->bytes - (fits > 0 ? fits : 0);
        in->room += cut;
        in->bytes -= cut;
        s->ack_now = true;  // a probe of a closed window
    }
    if (in->bytes > 1 || flags & FIN)  // one byte can be a question if the window is open
        s->opens = 0;
    if (in->bytes)
        kept = data_in(s, seq, in);
    if (flags & FIN)
        s->ack_now = true;
    if (s->end_known && !s->ended && after(s->rcv_nxt, s->end_at) >= 0) {
        tip_forget_later(s);
        s->rcv_nxt++;
        s->rcv_adv = after(s->rcv_nxt, s->rcv_adv) > 0 ? s->rcv_nxt : s->rcv_adv;
        s->ended = true;
        s->ack_now = true;
    }
    return kept;
}

// ---- Connections without a socket ----------------------------------------------------------------

static bool same_ends(const tip_ends_t *a, const tip_ends_t *b) {
    return a->to_port == b->to_port && a->port == b->port && a->to_ip == b->to_ip && a->ip == b->ip && a->net == b->net;
}

static tip_socket_t *listener_of(const tip_ends_t *e) {
    for (tip_socket_t *s = tip.sockets; s < tip.sockets + TIP_SOCKETS; s++)
        if (s->state == TIP_LISTENS && s->ends.port == e->port && (!s->ends.ip || s->ends.ip == e->ip))
            return s;
    return NULL;
}

static uint32_t requests(const tip_socket_t *listener, bool complete) {
    uint32_t n = 0;
    for (const tip_half_t *p = tip.half; p < tip.half + TIP_HALF_OPEN; p++)
        n += p->ends.to_port && p->complete == complete && !p->quiet && listener_of(&p->ends) == listener;
    return n;
}

uint32_t tip_waiting(const tip_socket_t *listener) {
    return requests(listener, true);
}

// A client that will have to wait for a socket is told a closed window, so it keeps its request until there is one. If it
// sent it at once, that would be lost, and come again later and later
static uint32_t window_of_request(const tip_socket_t *listener, uint32_t before) {
    return tip_wants(listener) > before + tip_waiting(listener) ? FIRST_WINDOW : 0;
}

static void answer_half(tip_half_t *p) {
    const tip_socket_t *listener = listener_of(&p->ends);
    segment_t g = {p->iss, p->irs + 1, SYN | ACK, listener ? window_of_request(listener, requests(listener, false) - 1) : 0};
    p->closed |= !g.window;
    if (transmit(&p->ends, p->mac, &g) && !p->complete) {  // who waits for a socket gets no more time by asking again
        p->at = tip.now;
        p->tries += p->tries < HALF_TRIES;  // also when he asks again
    }
}

static uint32_t next_of(const tip_half_t *p) {
    return p->irs + 1 + (p->request ? p->request->bytes : 0);
}

// The only way to write a whole place, as it can own a packet
static void set_place(tip_half_t *p, tip_half_t now) {
    tip_drop_request(p->request);
    *p = now;
}

static void leave_line(tip_half_t *p) {
    set_place(p, (tip_half_t){0});
}

// It may believe that it is connected. Without a reset it would try again later and later
static void refuse(tip_half_t *p) {
    segment_t g = {p->iss + 1, next_of(p), RST | ACK};
    transmit(&p->ends, p->mac, &g);
    leave_line(p);
    tip.refused++;
}

// RFC 6528
static uint32_t first_number(const tip_ends_t *e) {
    return net_hash((uint32_t[4]){e->ip, e->to_ip, (uint32_t)e->port << 16 | e->to_port}) + tip.now * 250;
}

// While all places for requests are taken, what we would have to remember goes into our first number, and comes back with
// the ACK (SYN cookies, RFC 4987). Such a request gets no second answer if the first one gets lost
static const uint16_t cookie_mss[4] = {MSS_DEFAULT, 1024, 1360, TIP_MSS};

static uint32_t cookie(const tip_ends_t *e, uint32_t irs, uint32_t period) {
    return net_hash((uint32_t[4]){~period, e->to_ip, (uint32_t)e->port << 16 | e->to_port, irs}) & ~3u;
}

static void answer_cookie(const tip_ends_t *e, const uint8_t *mac, uint32_t irs, uint32_t mss, uint32_t window) {
    uint32_t i = 3;
    while (i && cookie_mss[i] > mss)
        i--;
    segment_t g = {cookie(e, irs, tip.now / COOKIE_MS) + i, irs + 1, SYN | ACK, window};
    if (transmit(e, mac, &g)) {
        tip.cookies = true;
        tip.cookie_at = tip.now;
    }
}

static uint32_t cookie_age(const tip_ends_t *e, uint32_t irs, uint32_t number) {  // COOKIE_KNOWN = it is none of ours
    uint32_t period = tip.now / COOKIE_MS, age = 0;
    while (age < COOKIE_KNOWN && cookie(e, irs, period - age) != (number & ~3u))
        age++;
    return age;
}

static uint32_t places_of(uint32_t ip) {
    uint32_t n = 0;
    for (tip_half_t *p = tip.half; p < tip.half + TIP_HALF_OPEN; p++)
        n += p->ends.to_port && p->ends.to_ip == ip;
    return n;
}

// For a client that is real, as it has answered: a free place, or that of the oldest one that has not, or has asked for nothing.
// Without such a one the computer with the most places loses its youngest, as long as it still has more than this one then. So
// nobody can keep all of them from others, and clients behind one router can have all while nobody else asks. NULL = none
static tip_half_t *place_to_wait(const tip_ends_t *e) {
    tip_half_t *oldest = NULL, *youngest = NULL;
    uint32_t most_places = places_of(e->to_ip) + 1;
    for (tip_half_t *p = tip.half; p < tip.half + TIP_HALF_OPEN; p++) {
        if (!p->ends.to_port)
            return p;
        if ((!p->complete || p->quiet) && (!oldest || after(oldest->at, p->at) > 0))
            oldest = p;
    }
    for (tip_half_t *p = tip.half; !oldest && p < tip.half + TIP_HALF_OPEN; p++) {
        uint32_t n = places_of(p->ends.to_ip);
        if (n > most_places || (youngest && n == most_places && after(p->at, youngest->at) > 0)) {
            most_places = n;
            youngest = p;
        }
    }
    return oldest ? oldest : youngest;
}

static void request_in(const tip_ends_t *e, const tcp_t *h, uint32_t header_bytes, uint32_t length,
                       const uint8_t *mac) {
    tip_socket_t *listener = listener_of(e);
    if (!listener) {
        answer_reset(e, mac, h, length);
        return;
    }
    uint32_t irs = swap32(h->seq), mss = mss_of(h, header_bytes);
    tip_half_t *p = NULL;
    for (tip_half_t *k = tip.half; k < tip.half + TIP_HALF_OPEN; k++)
        if (same_ends(&k->ends, e) || (!p && !k->ends.to_port))
            p = k;
    if (!p) {
        uint32_t window = window_of_request(listener, 0);
        if (window || place_to_wait(e)) {
            answer_cookie(e, mac, irs, mss, window);
        } else {  // we could not remember that it waits
            answer_reset(e, mac, h, length);
            tip.refused++;
        }
        return;
    }
    if (!p->ends.to_port || p->irs != irs) {  // else our answer got lost
        set_place(p, (tip_half_t){.ends = *e, .mss = mss, .irs = irs, .iss = first_number(e)});
        memcpy(p->mac, mac, 6);
    }
    answer_half(p);
}

// Gives the socket of the new connection
static tip_socket_t *gets_socket(tip_half_t *p, tip_socket_t *listener) {
    tip_socket_t *s = tip_accepts(listener);
    if (!s)
        return NULL;
    s->ends = p->ends;
    s->mss = p->mss;
    begin(s, p->iss + 1);
    s->ready = s->una;
    first_window(s, next_of(p));
    opened(s);
    s->wnd = s->wnd_max = p->window;
    s->wl1 = p->irs + 1;
    s->wl2 = p->iss + 1;
    tip_mac_learn(p->ends.net, p->ends.to_ip, p->mac);
    if (p->tries == 1 && !p->complete)
        measured(s, after(tip.now, p->at));
    if (p->closed) {
        s->opens = OPEN_TRIES;
        s->ack_at = tip.now;
    }
    s->unused = !p->request;
    s->rx = p->request;
    s->held = !!p->request;
    p->request = NULL;
    leave_line(p);
    return s;
}

bool tip_line_up(tip_socket_t *s) {
    const uint8_t *mac;
    if (!s->unused || s->state != TIP_OPEN || s->ready != s->una || tip_mac(s->ends.net, s->ends.to_ip, &mac) != TIP_SENT)
        return false;
    for (tip_half_t *p = tip.half; p < tip.half + TIP_HALF_OPEN; p++)
        if (!p->ends.to_port) {
            set_place(p, (tip_half_t){.ends = s->ends, .mss = s->mss, .window = s->wnd, .iss = s->una - 1, .irs = s->rcv_nxt - 1,
                                      .at = tip.now, .complete = true, .closed = true, .quiet = true});
            memcpy(p->mac, mac, 6);
            tip_forget(s);
            return true;
        }
    return false;
}

static tip_half_t *first_waiting(const tip_socket_t *listener) {
    tip_half_t *first = NULL;
    for (tip_half_t *p = tip.half; p < tip.half + TIP_HALF_OPEN; p++)
        if (p->ends.to_port && p->complete && !p->quiet && listener_of(&p->ends) == listener &&
            (!first || after(first->at, p->at) > 0))
            first = p;
    return first;
}

// The last step of the handshake, or a later segment of a client that waits for a socket
static tip_socket_t *completes(tip_half_t *p, const tcp_t *h, uint32_t length, tip_in_t *in) {
    tip_socket_t *listener = listener_of(&p->ends);
    p->window = swap16(h->window);
    if (p->quiet && !length)
        return NULL;
    tip_socket_t *s = first_waiting(listener) ? NULL : gets_socket(p, listener);
    if (s)
        return s;
    // A quiet one has sent this because its window was open. If it had to do that again, it would be after a longer and longer pause
    if (p->quiet && in->bytes && swap32(h->seq) == p->irs + 1 && tip_may_wait())
        p->request = tip_keep_request(in);
    segment_t g = {p->iss + 1, next_of(p), ACK, 0};
    if (length || !p->complete)  // it asks if the window is open, or does not know yet that it is closed
        transmit(&p->ends, p->mac, &g);
    if (!p->complete || p->quiet)
        p->at = tip.now;
    p->complete = p->closed = true;
    p->quiet = false;
    return NULL;
}

static tip_socket_t *half_in(const tip_ends_t *e, const tcp_t *h, uint32_t length, const uint8_t *mac, tip_in_t *in) {
    uint32_t seq = swap32(h->seq), iss = swap32(h->ack) - 1;
    for (tip_half_t *p = tip.half; p < tip.half + TIP_HALF_OPEN; p++) {
        if (!same_ends(&p->ends, e))
            continue;
        if (!listener_of(e)) {  // closed meanwhile, but the other side may believe that it is connected
            leave_line(p);
            break;
        }
        if (h->flags & RST) {
            if (seq == next_of(p))
                leave_line(p);
        } else if (h->flags & ACK && iss != p->iss)
            break;  // it can be for a cookie from before
        else if (h->flags & ACK && after(seq, p->irs) > 0 &&
                 after(seq, p->irs + 1 + FIRST_WINDOW) <= 0)
            return completes(p, h, length, in);
        return NULL;
    }
    if (tip.cookies && h->flags & ACK && listener_of(e)) {
        // Only the first segment fits to it. It can get lost, so there is no reset for a later one, and it comes again
        uint32_t age = h->flags & (RST | SYN) ? COOKIE_KNOWN : cookie_age(e, seq - 1, iss);
        if (age < 2) {
            tip_half_t *p = place_to_wait(e);
            if (!p) {
                answer_reset(e, mac, h, length);
                tip.refused++;
                return NULL;
            }
            if (p->ends.to_port)
                refuse(p);
            set_place(p, (tip_half_t){.ends = *e, .mss = cookie_mss[iss & 3], .irs = seq - 1, .iss = iss, .closed = true});
            memcpy(p->mac, mac, 6);
            return completes(p, h, length, in);
        }
        if (age == COOKIE_KNOWN)
            return NULL;
    }
    answer_reset(e, mac, h, length);
    return NULL;
}

// True = it was for a connection that is over
static bool wait_in(const tip_ends_t *e, const tcp_t *h, uint32_t bytes, const uint8_t *mac) {
    for (tip_wait_t *w = tip.waits; w < tip.waits + TIP_WAITS; w++) {
        if (!same_ends(&w->ends, e))
            continue;
        uint32_t seq = swap32(h->seq), flags = h->flags;
        if (flags & RST) {  // ignored in TIME-WAIT, RFC 1337
            if (!w->ended && seq == w->rcv_nxt)
                w->ends.to_port = 0;
            return true;
        }
        if (flags & SYN && !(flags & ACK) && w->ended && after(seq, w->rcv_nxt) >= 0) {
            w->ends.to_port = 0;
            return false;  // a new connection, RFC 9293, 3.6.1
        }
        if (!w->ended && bytes && after(seq + bytes, w->rcv_nxt) > 0) {  // nobody reads it any more
            w->ends.to_port = 0;
            answer_reset(e, mac, h, bytes);
            return true;
        }
        if (!bytes && !(flags & (SYN | FIN)))
            return true;  // an ACK needs no answer
        if (flags & FIN && seq + bytes == w->rcv_nxt - w->ended) {
            w->rcv_nxt += !w->ended;
            w->ended = true;
            w->at = tip.now;
        }
        segment_t g = {w->nxt, w->rcv_nxt, ACK, TIP_WINDOW * TIP_MSS};  // not less than he was told before
        transmit(e, mac, &g);
        return true;
    }
    return false;
}

bool tcp_segment(const tip_ends_t *e, const tcp_t *h, uint32_t header_bytes, tip_in_t *in) {
    const uint8_t *mac = ((ethernet_t *)in->frame)->from;
    uint32_t flags = h->flags, length = in->bytes + !!(flags & SYN) + !!(flags & FIN);
    tip_socket_t *s = NULL;
    for (tip_socket_t *k = tip.sockets; k < tip.sockets + TIP_SOCKETS; k++)
        if (k->state >= TIP_CONNECTS && k->state <= TIP_OPEN && same_ends(&k->ends, e))
            s = k;
    if (!s && wait_in(e, h, in->bytes, mac))
        return false;
    if (!s) {
        if ((flags & (SYN | ACK | RST)) == SYN) {
            request_in(e, h, header_bytes, length, mac);
            return false;
        }
        s = half_in(e, h, length, mac, in);
    }
    if (!s)
        return in->kept;
    if (s->state == TIP_CONNECTS) {
        answered(s, e, mac, h, header_bytes, length);
        return false;
    }
    return connection_in(s, e, h, in);
}

// ---- Calls and timers ----------------------------------------------------------------------------

void tip_listen(tip_socket_t *s) {
    s->state = TIP_LISTENS;
}

bool tip_connect(tip_socket_t *s, uint32_t ip, uint16_t port) {
    uint32_t net = tip_net_for(ip);
    if (!tip.nets[net].ip || !ip || (ip & 0xff) >= 0xe0)
        return false;
    s->ends = (tip_ends_t){tip.nets[net].ip, ip, s->ends.port, port, net};
    begin(s, first_number(&s->ends));
    first_window(s, 0);  // rcv_nxt is not known yet
    s->ready = s->una + 1;  // data starts behind the SYN
    s->mss = MSS_DEFAULT;
    s->state = TIP_CONNECTS;
    return true;
}

static void timeout(tip_socket_t *s) {
    bool probe = !s->wnd;
    s->counts = false;
    if (syn_open(s)) {
        s->nxt = s->una;
        s->tries++;
        tip.timeouts++;
        return;
    }
    if (!s->tries && !s->probed && !s->recovers && in_flight(s) > s->mss && s->rtt) {
        s->probed = true;
        if (!s->wnd || !send_next(s, true)) {  // new data asks for an ACK as well, and is never sent for nothing
            uint32_t end = least(in_flight(s), s->ready - s->una), n = least(end, s->mss);
            bool fin = sent_end(s);
            send(s, s->una + end - n, n, fin ? FIN : 0);
        }
        start_timer(s);
        return;
    }
    if (!probe && in_flight(s)) {
        if (!s->tries)
            halve(s);
        tip.timeouts++;
        s->cwnd = s->mss;
        s->recovers = false;
        s->dup_acks = 0;
        s->recover = s->max;
    }
    s->nxt = s->una;
    if (send_next(s, true) && s->tries < 15)
        s->tries++;
    start_timer(s);
}

static void keep_alive(tip_socket_t *s) {
    int32_t quiet = after(tip.now, s->heard_at) - KEEPALIVE_MS;
    if (!s->keepalive || s->counts)
        return;
    if (quiet < 0) {
        s->dup_acks = 0;
        return;
    }
    uint32_t tries = quiet / KEEPALIVE_AGAIN_MS;
    if (tries >= KEEPALIVE_TRIES)
        over(s, TIP_TIMEOUT);
    else if (tries >= s->dup_acks && send(s, s->una - 1, 0, 0))
        s->dup_acks = tries + 1;  // there are no others while nothing is on its way
}

void tcp_round(tip_socket_t *s) {
    if (syn_open(s)) {
        if (after(tip.now, s->stuck_at) > CONNECT_MS) {
            over(s, TIP_TIMEOUT);
            return;
        }
        if (s->counts && after(tip.now, s->timer) >= 0)
            timeout(s);
        if (s->nxt == s->una && send(s, s->una, 0, SYN)) {
            s->nxt++;
            start_timer(s);
        } else if (s->ack_now && s->state == TIP_ANSWERS)
            send(s, s->nxt, 0, 0);
        return;
    }
    if (s->counts && after(tip.now, s->stuck_at) > GIVE_UP_MS) {
        send_reset(s);
        over(s, TIP_TIMEOUT);
        return;
    }
    if (s->counts && after(tip.now, s->timer) >= 0)
        timeout(s);
    send_all(s);
    if (s->was_read && !s->ended && widen(s, (s->rcv_adv == s->rcv_nxt ? 1 : 2) * TIP_MSS))
        s->ack_now = true;
    s->was_read = false;
    // Nobody acknowledges that a window is open. If that gets lost, the client only asks after a pause that has doubled
    // each time while it waited in line
    if (s->opens && after(tip.now, s->ack_at) >= 0) {
        s->ack_now = true;
        s->ack_at = tip.now + (OPEN_MS << (OPEN_TRIES - s->opens--));
    }
    if (s->ack_now || (s->unacked && after(tip.now, s->ack_at) >= 0))
        send(s, empty_seq(s), 0, 0);
    keep_alive(s);
    maybe_over(s);
}

void tcp_rounds(void) {
    if (after(tip.now, tip.cookie_at) > 2 * COOKIE_MS)
        tip.cookies = false;
    for (tip_half_t *p = tip.half; p < tip.half + TIP_HALF_OPEN; p++) {
        if (p->ends.to_port && p->complete && (!listener_of(&p->ends) || after(tip.now, p->at) > PATIENCE_MS))
            refuse(p);
        if (!p->ends.to_port || p->complete || after(tip.now, p->at) < RTO_FIRST_MS << p->tries >> 1)
            continue;
        if (p->tries == HALF_TRIES)
            leave_line(p);
        else
            answer_half(p);
    }
    for (tip_socket_t *l = tip.sockets; l < tip.sockets + TIP_SOCKETS; l++)
        for (tip_half_t *p; l->state == TIP_LISTENS && (p = first_waiting(l)) && gets_socket(p, l);) {
        }
    for (tip_wait_t *w = tip.waits; w < tip.waits + TIP_WAITS; w++)
        if (after(tip.now, w->at) > WAIT_MS)
            w->ends.to_port = 0;
}

void tcp_address(uint32_t net, uint32_t ip) {
    for (tip_socket_t *s = tip.sockets; s < tip.sockets + TIP_SOCKETS; s++)
        if (ip && s->state >= TIP_CONNECTS && s->state <= TIP_OPEN && s->ends.net == net && s->ends.ip != ip)
            over(s, TIP_TIMEOUT);
}
