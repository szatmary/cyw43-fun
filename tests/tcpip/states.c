// Our TCP/IP against single segments, hand-made: each state with each kind of segment, and the rules that a stream of
// good segments never shows. states [name] runs one test or all.
#include "peer.h"

_Static_assert(TIP_NETS == 2, "for nets()");

enum { HIS = 5000 };  // his first number; ours is `isn`

static tip_socket_t *const one = &tip.sockets[0];

static seg_t in(uint32_t seq, uint32_t ack, uint32_t flags, uint32_t bytes) {  // to the connection of open_()
    return (seg_t){.from_port = 4000, .to_port = 80, .seq = seq, .ack = ack, .flags = flags, .window = 8000, .bytes = bytes};
}

static void gives(uint32_t flags, uint32_t seq, uint32_t ack, uint32_t bytes, int line) {
    rounds();
    got_t g = segment(-1);
    same("number of answers", segments(), 1, line);
    same("flags", g.flags & ~P, flags, line);
    same("seq", g.seq, seq, line);
    if (flags & A)
        same("ack", g.ack, ack, line);
    same("bytes", g.bytes, bytes, line);
    for (uint32_t i = 0; i < bytes; i++)
        same("data", g.data[i], byte_at(seq + i), line);
    forget_sent();
}
#define GIVES(flags, seq, ack, bytes) gives(flags, seq, ack, bytes, __LINE__)
#define GIVES_NOTHING() (rounds(), segments() ? tell_last() : (void)0, SAME(segments(), 0))

static void tell_last(void) {
    got_t g = segment(-1);
    printf("it has sent: flags %u seq %u ack %u window %u, %u bytes\n", g.flags, g.seq, g.ack, g.window, g.bytes);
}

static void put(tip_socket_t *s, uint32_t bytes) {  // pattern by seq, as in byte_at()
    while (bytes) {
        uint32_t n = bytes, seq = s->ready;
        uint8_t *to = tip_space(s, &n);
        MUST(to);
        n = least(n, bytes);
        for (uint32_t i = 0; i < n; i++)
            to[i] = byte_at(seq + i);
        tip_written(s, n);
        bytes -= n;
    }
}

static uint32_t take_all(tip_socket_t *s, uint32_t seq) {  // reads it, and it must be the pattern
    uint32_t n = 0;
    while (s->rx) {
        for (uint32_t i = 0; i < s->rx->bytes; i++, n++)
            SAME(tip_piece_data(s->rx)[i], byte_at(seq + n));
        tip_read(s, s->rx->bytes);
    }
    return n;
}

static tip_socket_t *listen_(void) {
    begin_test();
    tip_socket_t *l = &tip.sockets[TIP_SOCKETS - 1];
    tip_reserve(l, 0, 80, false, false);
    tip_listen(l);
    send_arp_answer(THEM, their_mac);
    return l;
}

static void open_(void) {  // sockets[0] is connected to his port 4000
    listen_();
    send_segment(in(HIS, 0, S, 0));
    GIVES(S | A, isn, HIS + 1, 0);
    send_segment(in(HIS + 1, isn + 1, A, 0));
    GIVES_NOTHING();
    SAME(one->state, TIP_OPEN);
    SAME(one->ends.to_port, 4000);
}

static void connect_(uint32_t ip, uint16_t from) {
    tip_reserve(one, 0, from, false, false);
    MUST(tip_connect(one, ip, 4000));
}

static void request_(void) {  // sockets[0] has sent its SYN from port 80
    begin_test();
    connect_(THEM, 80);
    rounds();
    SAME(sent[0].data[13], 6);  // ARP
    send_arp_answer(THEM, their_mac);
    forget_sent();
    GIVES(S, isn, 0, 0);
}

// ---- Connections ---------------------------------------------------------------------------------

static void handshakes(void) {
    open_();
    SAME(one->mss, 536);
    request_();
    send_segment((seg_t){.from_port = 4000, .to_port = 80, .seq = HIS, .ack = isn + 1, .flags = S | A, .window = 500,
                         .options = (const uint8_t *)"\2\4\3\xe8"});
    GIVES(A, isn + 1, HIS + 1, 0);
    SAME(one->state, TIP_OPEN);
    SAME(one->mss, 1000);
    SAME(one->wnd, 500);
    // Options that are damaged, and sizes that are not useful
    static const struct {
        const char *options;
        uint32_t mss;
    } list[] = {{"\2\4\5\xb4", 1460}, {"\2\4\xff\xff", 1460}, {"\2\4\0\0", 64}, {"\2\5\5\xb4", 536}, {"\2\3\5\xb4", 536},
                {"\2\0\5\xb4", 536}, {"\1\1\1\2", 536}, {"\0\2\4\5", 536}, {"\3\3\7\2", 536}, {"\1\2\1\1", 536}};
    for (uint32_t i = 0; i < sizeof list / sizeof *list; i++) {
        listen_();
        seg_t g = in(HIS, 0, S, 0);
        g.options = (const uint8_t *)list[i].options;
        send_segment(g);
        got_t o = segment(-1);
        SAME(o.options[0] << 24 | o.options[1] << 16 | o.options[2] << 8 | o.options[3], 0x020405b4);
        send_segment(in(HIS + 1, isn + 1, A, 0));
        SAME(one->mss, list[i].mss);
    }
}

static void requests(void) {  // in SYN-SENT
    request_();
    send_segment(in(HIS, isn, S | A, 0));  // acknowledges nothing
    GIVES(R, isn, 0, 0);
    send_segment(in(HIS, isn + 2, A, 0));
    GIVES(R, isn + 2, 0, 0);
    send_segment(in(HIS, isn + 2, R | A, 0));
    send_segment(in(HIS, 0, R, 0));
    send_segment(in(HIS, isn + 1, A, 0));
    send_segment(in(HIS, 0, F, 0));
    GIVES_NOTHING();
    SAME(one->state, TIP_CONNECTS);
    send_segment(in(HIS, isn + 1, R | A, 0));
    SAME(one->state, TIP_OVER);
    SAME(one->error, TIP_REFUSED);

    request_();  // nobody answers
    uint32_t at = tip.now, times[6], n = 0;
    while (one->state != TIP_OVER) {
        pass(1);
        if (segments()) {
            times[n++] = tip.now - at;
            forget_sent();
        }
    }
    SAME(n, 4);
    SAME(times[0], 1000);
    SAME(times[1], 3000);
    SAME(times[2], 7000);
    SAME(times[3], 15000);
    SAME(one->error, TIP_TIMEOUT);
    SAME((tip.now - at) / 1000, 18);

    begin_test();  // not there, not even for ARP
    connect_(THEM + (9 << 24), 80);
    pass(19000);
    SAME(segments(), 0);
    SAME(one->error, TIP_TIMEOUT);

    request_();  // data waits for the connection
    put(one, 100);
    GIVES_NOTHING();
    send_segment(in(HIS, isn + 1, S | A, 0));
    GIVES(A, isn + 1, HIS + 1, 100);
}

static void both_at_once(void) {
    request_();
    put(one, 10);
    send_segment(in(HIS, 0, S, 0));
    SAME(one->state, TIP_ANSWERS);
    GIVES(S | A, isn, HIS + 1, 0);
    send_segment(in(HIS, isn + 1, S | A, 0));  // his SYN again, now he has ours
    GIVES(A, isn + 1, HIS + 1, 0);
    SAME(one->state, TIP_ANSWERS);
    send_segment(in(HIS + 1, isn + 1, A, 0));
    SAME(one->state, TIP_OPEN);
    GIVES(A, isn + 1, HIS + 1, 10);

    request_();
    send_segment(in(HIS, 0, S, 0));
    rounds();
    forget_sent();
    send_segment(in(HIS + 1, isn + 5, A, 0));
    GIVES(R, isn + 5, 0, 0);
    SAME(one->state, TIP_ANSWERS);
    send_segment(in(HIS + 1, 0, R, 0));
    SAME(one->error, TIP_REFUSED);
}

// Each state of RFC 9293 after the handshake, made by who ended first
typedef enum { OPENED, FIN_WAIT_1, FIN_WAIT_2, CLOSE_WAIT, CLOSING, LAST_ACK, TIME_WAIT, LEFT, STATES } rfc_state_t;
static uint32_t una, nxt, rcv;  // of the connection

static void go_to(rfc_state_t to) {
    open_();
    una = nxt = isn + 1;
    rcv = HIS + 1;
    if (to == CLOSE_WAIT || to == LAST_ACK) {
        send_segment(in(rcv++, una, F | A, 0));
        GIVES(A, nxt, rcv, 0);
    }
    if (to == OPENED || to == CLOSE_WAIT)
        return;
    if (to == LEFT)
        tip_close(one);
    else
        tip_end(one);
    GIVES(F | A, nxt++, rcv, 0);
    if (to == FIN_WAIT_1 || to == LAST_ACK)
        return;
    if (to == CLOSING)
        send_segment(in(rcv++, una, F | A, 0));
    else
        send_segment(in(rcv, una = nxt, A, 0));
    if (to == TIME_WAIT)
        send_segment(in(rcv++, nxt, F | A, 0));
    rounds();
    if (to == TIME_WAIT)
        SAME(one->state, TIP_OVER);
    if (to == LEFT)
        SAME(one->state, TIP_FREE);
    forget_sent();
}

static void ends(void) {
    for (rfc_state_t s = FIN_WAIT_1; s <= LAST_ACK; s++) {  // the good way out of each
        go_to(s);
        if (s != CLOSING && s != LAST_ACK && s != CLOSE_WAIT) {
            SAME(one->state, TIP_OPEN);
            send_segment(in(rcv, nxt, F | A, 30));
            rcv += 31;
            GIVES(A, nxt, rcv, 0);
            SAME(one->state, TIP_OVER);
            SAME(take_all(one, rcv - 31), 30);  // what came before the end can still be read
        } else {
            if (s == CLOSE_WAIT) {
                put(one, 20);
                tip_end(one);
                GIVES(F | A, nxt, rcv, 20);
                nxt += 21;
            }
            send_segment(in(rcv, nxt, A, 0));
            GIVES_NOTHING();
            SAME(one->state, TIP_OVER);
        }
        SAME(one->error, TIP_OK);
        send_segment(in(rcv - 1, nxt, F | A, 0));  // his FIN again: our ACK got lost
        if (s == CLOSE_WAIT || s == LAST_ACK)
            GIVES(R, nxt, 0, 0);  // he was the first, so he has to wait
        else
            GIVES(A, nxt, rcv, 0);
    }
    go_to(LEFT);  // what comes after tip_close() gets lost, and he has to know
    send_segment(in(rcv, nxt, A, 10));
    GIVES(R, nxt, 0, 0);
    go_to(LEFT);
    send_segment(in(rcv, nxt, F | A, 0));
    GIVES(A, nxt, rcv + 1, 0);
    go_to(OPENED);
    send_segment(in(rcv, nxt, A, 10));
    tip_close(one);  // with unread data
    GIVES(R | A, nxt, rcv + 10, 0);
    SAME(one->state, TIP_FREE);
    go_to(OPENED);
    tip_close(one);
    rounds();
    forget_sent();
    send_segment(in(rcv, nxt, A, 10));
    GIVES(R | A, nxt + 1, rcv, 0);
    SAME(one->state, TIP_FREE);
}

static void all_segments(void) {  // every state, every flag, and numbers on all sides of the window
    uint32_t tested = 0;
    for (rfc_state_t state = OPENED; state < STATES; state++)
        for (uint32_t flags = 0; flags < 64; flags++)
            for (int where = 0; where < 7; where++)
                for (int ack = 0; ack < 5; ack++)
                    for (int size = 0; size < 3; size++, tested++) {
                        go_to(state);
                        pass(600);  // so that a challenge ACK is allowed
                        forget_sent();
                        uint32_t window = one->state == TIP_OPEN ? one->rcv_adv - one->rcv_nxt : 2 * TIP_MSS;
                        const uint32_t seqs[] = {rcv, rcv - 1, rcv - 5000, rcv + 1, rcv + window - 1, rcv + window, rcv + window + 1};
                        const uint32_t acks[] = {nxt, una, una - 1, nxt + 1, una - 100000}, sizes[] = {0, 1, 700};
                        bool was_open = one->state == TIP_OPEN;
                        send_segment(in(seqs[where], acks[ack], flags, sizes[size]));
                        rounds();
                        got_t g = segment(-1);
                        bool still = one->state == TIP_OPEN, exact = where == 0;
                        if (flags & R) {  // RFC 5961: only the exact number resets, and nobody answers with a reset
                            SAME(g.flags & R, 0);
                            SAME(was_open && !still, was_open && exact);
                            continue;
                        }
                        if (flags & S && was_open) {  // never ends it, and the answer is an ACK
                            SAME(still, true);
                            SAME(g.flags, A);
                            SAME(one->held, 0);
                            continue;
                        }
                        if (!(flags & A) && was_open) {  // not acceptable
                            SAME(still, true);
                            SAME(one->held, 0);
                            SAME(one->ended, state == CLOSE_WAIT || state == CLOSING || state == LAST_ACK);
                        }
                        if (was_open && (ack == 3 || ack == 4)) {  // for something never sent, or long ago
                            SAME(still, true);
                            SAME(one->held, 0);
                            SAME(one->una, una);
                        }
                        if (was_open && still && sizes[size] && flags & A && ack < 3 && where < 5) {
                            bool open_side = state <= FIN_WAIT_2;
                            uint32_t got = !open_side ? 0 : where == 0 ? sizes[size] : where == 1 ? sizes[size] - 1 : 0;
                            SAME(take_all(one, rcv), got);
                        }
                        if (was_open && still)
                            SAME(one->una, flags & A && ack == 0 && where != 6 ? nxt : una);
                    }
    printf("%u segments\n", tested);
}

static void no_connection(void) {
    begin_test();
    for (uint32_t flags = 0; flags < 64; flags++) {
        send_segment(in(HIS, 77, flags, 5));
        if (flags & R)
            GIVES_NOTHING();
        else if (flags & A)
            GIVES(R, 77, 0, 0);
        else
            GIVES(R | A, 0, HIS + 5 + !!(flags & S) + !!(flags & F), 0);
    }
    listen_();  // only a SYN without anything else makes a connection
    for (uint32_t flags = 0; flags < 64; flags++) {
        send_segment(in(HIS, 77, flags, 0));
        rounds();
        bool opens = (flags & (S | A | R)) == S;
        SAME(segment(-1).flags & (S | A), opens ? S | A : flags & (A | R) ? 0 : A);
        SAME(one->state, TIP_FREE);
        forget_sent();
        memset(tip.half, 0, sizeof tip.half);
    }
}

// ---- Listening -----------------------------------------------------------------------------------

static void half_open(void) {
    listen_();
    send_segment(in(HIS, 0, S, 0));
    GIVES(S | A, isn, HIS + 1, 0);
    send_segment(in(HIS, 0, S, 0));  // ours got lost: the same numbers again
    GIVES(S | A, isn, HIS + 1, 0);
    send_segment(in(HIS + 1, isn + 9, A, 0));
    GIVES(R, isn + 9, 0, 0);
    send_segment(in(HIS + 2, 0, R, 0));  // not exact
    send_segment(in(HIS + 1, isn + 1, A, 50));
    GIVES_NOTHING();
    SAME(take_all(one, HIS + 1), 50);
    listen_();
    send_segment(in(HIS, 0, S, 0));
    send_segment(in(HIS + 1, 0, R, 0));
    forget_sent();
    send_segment(in(HIS + 1, isn + 1, A, 0));
    GIVES(R, isn + 1, 0, 0);
    tip_socket_t *l = listen_();
    send_segment(in(HIS, 0, S, 0));
    tip_abort(l);  // the listener is closed before the last step
    forget_sent();
    send_segment(in(HIS + 1, isn + 1, A, 0));
    GIVES(R, isn + 1, 0, 0);
    listen_();  // he never answers
    send_segment(in(HIS, 0, S, 0));
    pass(60000);
    SAME(segments(), 5);
    SAME(tip.half[0].ends.to_port, 0);
    listen_();  // he asks again and again, and then no more
    for (uint32_t i = 0; i < 40; i++)
        send_segment(in(HIS, 0, S, 0));
    forget_sent();
    pass(60000);
    SAME(segments(), 0);
    SAME(tip.half[0].ends.to_port, 0);
    listen_();
    send_segment(in(HIS, 0, S, 0));
    SAME(segment(-1).window, 2 * TIP_MSS);
    forget_sent();
    accept_limit = 0;  // now somebody else has the last socket
    send_segment(in(HIS + 1, isn + 1, A, 10));
    SAME(segment(-1).window, 0);
    GIVES(A, isn + 1, HIS + 1, 0);
    send_segment(in(HIS + 1, isn + 1, A, 0));
    GIVES_NOTHING();
    accept_limit = TIP_SOCKETS;
    rounds();
    SAME(one->state, TIP_OPEN);
    MUST(segment(-1).window >= 2 * TIP_MSS);
    GIVES(A, isn + 1, HIS + 1, 0);
    send_segment(in(HIS + 1, isn + 1, A, 10));
    SAME(take_all(one, HIS + 1), 10);
}

static void line_step_of(uint32_t from, uint16_t port, uint32_t flags, uint32_t ack, uint32_t bytes) {
    seg_t g = in(HIS + !(flags & S), ack, flags, bytes);
    g.from = from;
    g.from_port = port;
    send_segment(g);
}
static void line_step(uint16_t port, uint32_t flags, uint32_t ack, uint32_t bytes) {
    line_step_of(THEM, port, flags, ack, bytes);
}

// More clients than sockets: each gets one in the order they came, and nobody asks in vain
static uint32_t segments_to(uint16_t port) {
    uint32_t n = 0;
    for (uint32_t i = 0; i < segments(); i++)
        n += segment(i).to_port == port;
    return n;
}
static void line(void) {
    tip_socket_t *l = listen_();
    uint32_t iss[TIP_HALF_OPEN];
    accept_limit = 0;
    for (uint32_t i = 0; i < TIP_HALF_OPEN; i++) {
        line_step(5000 + i, S, 0, 0);
        SAME(segment(-1).flags, S | A);
        SAME(segment(-1).window, 0);
        iss[i] = segment(-1).seq;
        line_step(5000 + i, A, iss[i] + 1, 0);
        pass(1);
    }
    SAME(tip_waiting(l), TIP_HALF_OPEN);
    forget_sent();
    line_step(6000, S, 0, 0);  // the line is full, and he is told at once
    GIVES(R | A, 0, HIS + 1, 0);
    SAME(tip.refused, 1);
    line_step(5001, A, iss[1] + 1, 1);  // he asks if the window is open
    SAME(segment(-1).window, 0);
    line_step(5000, R, 0, 0);  // and the first one gives up
    SAME(tip_waiting(l), TIP_HALF_OPEN - 1);
    pass(10000);
    for (uint32_t i = 1; i < 4; i++) {
        accept_limit = 1;
        forget_sent();
        rounds();
        SAME(one->state, TIP_OPEN);
        SAME(one->ends.to_port, 5000 + i);
        SAME(segment(-1).to_port, 5000 + i);
        MUST(segment(-1).window >= 2 * TIP_MSS);
        forget_sent();
        pass(1500);  // he does not hear it
        SAME(segments_to(5000 + i), 3);
        line_step(5000 + i, A, iss[i] + 1, 20);
        forget_sent();
        pass(5000);
        MUST(segments_to(5000 + i) <= 1);
        SAME(take_all(one, HIS + 1), 20);
        line_step(7000 + i, S, 0, 0);  // who comes now has to wait behind the others
        SAME(segment(-1).window, 0);
        accept_limit = 0;
        tip_forget(one);
    }
    forget_sent();
    pass(31500);  // too long: a reset for those of the beginning
    uint32_t resets = 0;
    for (uint32_t i = 0; i < segments(); i++)
        resets += !!(segment(i).flags & R);
    SAME(resets, TIP_HALF_OPEN - 4);
    SAME(tip.refused, 1 + resets);
    SAME(tip_waiting(l), 0);
    line_step(5005, A, iss[5] + 1, 10);
    SAME(segment(-1).flags & R, R);
}

// Told to wait, but there is a socket as soon as its handshake is complete: then it has to hear that it can begin
static void place_after_all(void) {
    listen_();
    accept_limit = 0;
    line_step(5000, S, 0, 0);
    SAME(segment(-1).window, 0);
    uint32_t iss = segment(-1).seq;
    accept_limit = TIP_SOCKETS;
    forget_sent();
    line_step(5000, A, iss + 1, 0);
    rounds();
    SAME(segments_to(5000), 1);
    SAME(segment(-1).flags, A);
    SAME(segment(-1).window > 0, true);
    pass(250);  // that one can get lost
    SAME(segments_to(5000), 2);
}

// One computer has the whole line. Others get places in it, until it has no more than one above them, but not for a SYN alone:
// that can have any sender
static void fair_line(void) {
    enum { OTHER = THEM + (1u << 24) };
    tip_socket_t *l = listen_();
    accept_limit = 0;
    for (uint32_t i = 0; i < TIP_HALF_OPEN; i++) {
        line_step(5000 + i, S, 0, 0);
        line_step(5000 + i, A, segment(-1).seq + 1, 0);
        pass(1);
    }
    SAME(tip_waiting(l), TIP_HALF_OPEN);
    for (uint32_t i = 0; i < TIP_HALF_OPEN / 2; i++) {
        forget_sent();
        line_step_of(OTHER, 6000 + i, S, 0, 0);
        SAME(segments(), 1);
        SAME(segment(0).flags, S | A);
        SAME(segment(0).window, 0);
        SAME(tip.refused, i);
        uint32_t iss = segment(0).seq;
        forget_sent();
        line_step_of(OTHER, 6000 + i, A, iss + 1, 0);
        SAME(segment(0).to_port, 5000 + TIP_HALF_OPEN - 1 - i);  // its youngest
        SAME(segment(0).flags, R | A);
        SAME(tip.refused, i + 1);
        SAME(tip_waiting(l), TIP_HALF_OPEN);
        pass(1);
    }
    forget_sent();
    line_step_of(OTHER, 7000, S, 0, 0);  // now both have half of it
    SAME(segment(0).flags, R | A);
    line_step(7001, S, 0, 0);
    SAME(segment(-1).flags, R | A);
    accept_limit = 1;
    rounds();
    SAME(one->ends.to_port, 5000);  // and who came first is still the first
}

// A client without a place among the requests, but with a cookie: it is real, so another one has to go, and that one is told
static void line_of_requests(void) {
    tip_socket_t *l = listen_();
    for (uint32_t i = 0; i < TIP_HALF_OPEN; i++) {
        line_step(5000 + i, S, 0, 0);
        pass(1);
    }
    uint32_t first = tip.half[TIP_HALF_OPEN - 1].ends.to_port == 5000 ? tip.half[TIP_HALF_OPEN - 1].iss : tip.half[0].iss;
    uint32_t iss[2];
    for (uint32_t i = 0; i < 2; i++) {
        line_step(6000 + i, S, 0, 0);
        SAME(segment(-1).flags, S | A);
        iss[i] = segment(-1).seq;
    }
    forget_sent();
    accept_limit = 0;
    line_step(6000, A, iss[0] + 1, 0);
    SAME(segment(0).to_port, 5000);
    SAME(segment(0).flags, R | A);
    SAME(segment(0).seq, first + 1);
    SAME(tip.refused, 1);
    SAME(tip_waiting(l), 1);
    for (tip_half_t *p = tip.half; p < tip.half + TIP_HALF_OPEN; p++)
        p->complete = true;
    line_step(6001, A, iss[1] + 1, 10);
    SAME(segment(-1).to_port, 6001);
    SAME(segment(-1).flags, R);
    SAME(segment(-1).seq, iss[1] + 1);
    SAME(tip.refused, 2);
    SAME(tip_waiting(l), TIP_HALF_OPEN);
}

static void flood(void) {  // requests from everywhere, and one that is real
    listen_();
    for (uint32_t i = 0; i < 20000; i++) {
        seg_t g = in(net_random(), 0, S, 0);
        g.from = THEM + ((i % 200) << 24);
        g.from_port = net_random() | 1;
        g.options = (const uint8_t *)"\2\4\5\x50";
        if (i == 10000) {
            g.from = THEM;
            g.from_port = 4000;
            g.seq = HIS;
            forget_sent();
        }
        send_segment(g);
        if (i == 10000) {
            uint32_t iss = segment(-1).seq;
            send_segment(in(HIS + 1461, iss + 1, A, 10));  // the first segment got lost: no reset, and not taken for it
            SAME(segments(), 1);
            SAME(one->state, TIP_FREE);
            send_segment(in(HIS + 1, iss + 2000, A, 10));  // a wrong guess
            SAME(one->state, TIP_FREE);
            send_segment(in(HIS + 1, iss + 1, A, 10));
            SAME(one->state, TIP_OPEN);
            SAME(one->mss, 1360);
            quiet = true;
        }
        if (i % 20 == 0)
            pass(1);
    }
    quiet = false;
    SAME(one->state, TIP_OPEN);
    SAME(take_all(one, HIS + 1), 10);
    pass(100000);  // and then all is as before
    forget_sent();
    seg_t g = in(HIS + 1, 7, A, 0);
    g.from_port = 4001;
    send_segment(g);
    GIVES(R, 7, 0, 0);
    g = in(HIS, 0, S, 0);
    g.from_port = 4001;
    for (uint32_t i = 0; i < 3; i++) {  // a cookie is not valid for ever, and who comes too late has to know it
        forget_sent();
        for (uint32_t k = 0; k < TIP_HALF_OPEN; k++)
            tip.half[k].ends.to_port = 1;
        send_segment(g);
        memset(tip.half, 0, sizeof tip.half);
        uint32_t iss = segment(-1).seq;
        pass(i == 1 ? 16000 : 33000);
        tip.cookies = true;  // others got one meanwhile
        tip.cookie_at = tip.now;
        forget_sent();
        seg_t last = in(HIS + 1, iss + 1, A, 0);
        last.from_port = 4001;
        send_segment(last);
        SAME(tip.sockets[1].state, i == 1 ? TIP_OPEN : TIP_FREE);
        if (i != 1)
            GIVES(R, iss + 1, 0, 0);
        else
            tip_abort(&tip.sockets[1]);
    }
}

static void waits(void) {
    go_to(TIME_WAIT);
    tip_forget(one);
    send_segment(in(rcv, 0, R, 0));  // RFC 1337
    send_segment(in(rcv, nxt, A, 0));
    GIVES_NOTHING();
    send_segment(in(rcv - 100, nxt, S, 0));  // an old request
    GIVES(A, nxt, rcv, 0);
    send_segment(in(rcv + 10000, 0, S, 0));  // a new one
    GIVES(S | A, isn, rcv + 10001, 0);
    go_to(TIME_WAIT);
    tip_forget(one);
    pass(61000);
    forget_sent();
    send_segment(in(rcv - 1, nxt, F | A, 0));
    GIVES(R, nxt, 0, 0);
    begin_test();  // more of them than places: the oldest goes
    for (uint32_t i = 0; i < TIP_WAITS + 5; i++) {
        tip_reserve(one, 0, 80, false, true);
        tip_connect(one, THEM, 4000 + i);
        send_arp_answer(THEM, their_mac);
        rounds();
        seg_t g = in(HIS, isn + 1, S | A, 0);
        g.from_port += i;
        send_segment(g);
        tip_close(one);
        rounds();
        g = in(HIS + 1, isn + 2, F | A, 0);
        g.from_port += i;
        send_segment(g);
        pass(1);
        SAME(one->state, TIP_FREE);
    }
    SAME(tip_port_used(80, false, false), true);
    forget_sent();
    for (uint32_t i = 0; i < TIP_WAITS + 5; i++) {
        seg_t g = in(HIS + 1, isn + 2, F | A, 0);
        g.from_port += i;
        send_segment(g);
        GIVES(i < 5 ? R : A, isn + 2, HIS + 2, 0);
    }
    go_to(FIN_WAIT_2);  // his end comes when the socket is gone already
    tip_close(one);
    GIVES_NOTHING();
    SAME(one->state, TIP_FREE);
    send_segment(in(rcv, nxt, F | A, 0));
    GIVES(A, nxt, rcv + 1, 0);
    send_segment(in(rcv + 10000, 0, S, 0));
    GIVES(S | A, isn, rcv + 10001, 0);
}

static void aborts(void) {
    request_();
    tip_abort(one);  // he knows of no connection yet
    GIVES_NOTHING();
    open_();
    tip_abort(one);
    GIVES(R | A, isn + 1, HIS + 1, 0);
    for (uint32_t i = 0; i < 1000; i++) {
        tip_reserve(one, 0, 0, false, false);
        SAME(one->ends.port >= 49152, true);
        tip_forget(one);
    }
}

// ---- Data ----------------------------------------------------------------------------------------

static void order(void) {  // segments in every order, with overlaps
    for (uint32_t run = 0; run < 3000; run++) {
        isn = run & 1 ? 0u - net_random() % 3000 : 1000;
        listen_();
        uint32_t his = run & 2 ? 0u - net_random() % 6000 : HIS, got = 0, size = 1 + net_random() % 2900;
        send_segment(in(his, 0, S, 0));
        send_segment(in(his + 1, isn + 1, A, 0));
        bool ended = false;
        for (uint32_t i = 0; got < size || !one->ended; i++) {
            MUST(i < 3000);
            uint32_t at = i % 4 ? net_random() % (size + 1) : got, n = least(net_random() % 1460, size - at);
            bool last = at + n == size && !(net_random() & 1);
            ended |= last;
            send_segment(in(his + 1 + at, isn + 1, A | (last ? F : 0), n));
            if (i & 1)
                got += take_all(one, his + 1 + got);
            rounds();
            forget_sent();
            MUST(!one->ended || ended);
        }
        SAME(got + take_all(one, his + 1 + got), size);
        SAME(one->rcv_nxt, his + 2 + size);
    }
    isn = 1000;
}

static void small_ones(void) {  // share packets
    open_();
    for (uint32_t i = 0; i < 300; i++)
        send_segment(in(HIS + 1 + i, isn + 1, A, 1));
    SAME(tip.held, 1);
    SAME(take_all(one, HIS + 1), 300);
    SAME(tip.held, 0);
}

static void gap_makes_room(void) {  // segments after a gap never keep out the one that is missing
    open_();
    pass(1);
    for (uint32_t at = 2; at < TIP_WINDOW * TIP_MSS; at += 2)
        send_segment(in(HIS + 1 + at, isn + 1, A, 1));
    SAME(one->held, TIP_WINDOW);  // and take no more than full ones would
    SAME(one->later != NULL, true);
    SAME(one->rx == NULL, true);
    send_segment(in(HIS + 1, isn + 1, A, 1460));
    SAME(take_all(one, HIS + 1) >= 1460, true);
    open_();  // without gaps between them they share packets
    for (uint32_t at = 50; at < 1050; at += 50)
        send_segment(in(HIS + 1 + at, isn + 1, A, 50));
    SAME(one->held, 1);
    send_segment(in(HIS + 1, isn + 1, A, 50));
    SAME(take_all(one, HIS + 1), 1050);
}

static void acks(void) {
    open_();
    send_segment(in(HIS + 1, isn + 1, A, 100));
    GIVES_NOTHING();
    pass(38);
    SAME(segments(), 0);
    pass(5);
    GIVES(A, isn + 1, HIS + 101, 0);
    take_all(one, HIS + 1);
    one->mss = 1460;
    send_segment(in(HIS + 101, isn + 1, A, 1460));
    GIVES_NOTHING();
    send_segment(in(HIS + 1561, isn + 1, A, 1460));
    GIVES_NOTHING();  // it waits a little for the program, which reads
    uint32_t edge = one->rcv_adv;
    take_all(one, HIS + 101);
    rounds();
    GIVES(A, isn + 1, HIS + 3021, 0);
    MUST(after(one->rcv_adv, edge) >= 2 * TIP_MSS);
    pass(100);
    GIVES_NOTHING();
    send_segment(in(HIS + 3021, isn + 1, A, 1460));
    send_segment(in(HIS + 4481, isn + 1, A, 1460));
    pass(3);
    GIVES_NOTHING();
    pass(4);  // and which does not
    GIVES(A, isn + 1, HIS + 5941, 0);
    take_all(one, HIS + 3021);
    rounds();
    forget_sent();
    send_segment(in(HIS + 6041, isn + 1, A, 100));  // after a gap: at once
    GIVES(A, isn + 1, HIS + 5941, 0);
    send_segment(in(HIS + 5941, isn + 1, A, 100));  // fills it: at once
    GIVES(A, isn + 1, HIS + 6141, 0);
    send_segment(in(HIS + 5941, isn + 1, A, 100));  // again
    GIVES(A, isn + 1, HIS + 6141, 0);
    put(one, 50);  // with data there is no other ACK
    send_segment(in(HIS + 6141, isn + 1, A, 100));
    GIVES(A, isn + 1, HIS + 6241, 50);
    pass(100);
    GIVES_NOTHING();
}

static void old_numbers(void) {  // both sides send again what the other one has already
    open_();
    one->nodelay = true;
    put(one, 100);
    GIVES(A, isn + 1, HIS + 1, 100);
    put(one, 100);
    GIVES(A, isn + 101, HIS + 1, 100);
    send_segment(in(HIS + 1, isn + 1, A, 1000));
    pass(3000);
    SAME(one->tries > 0, true);
    forget_sent();
    send_segment(in(HIS + 1, isn + 1, A, 1000));
    GIVES(A, isn + 201, HIS + 1001, 0);  // not with the number of what is sent again
    send_segment(in(HIS + 1, isn + 101, A, 1000));  // also in an old segment the ACK counts
    SAME(one->una, isn + 101);
    send_segment(in(HIS + 1, isn + 202, A, 1000));  // but not one for what was never sent
    SAME(one->una, isn + 101);
    forget_sent();
    tip_abort(one);
    GIVES(R | A, isn + 201, HIS + 1001, 0);
}

static void blind(void) {  // RFC 5961: answers to guesses are few
    open_();
    pass(600);
    for (uint32_t i = 0; i < 100; i++) {
        send_segment(in(HIS + 2 + i, 0, R, 0));
        send_segment(in(HIS + 2 + i, 0, S, 0));
        send_segment(in(HIS + 1, isn + 1 + 100000 * i, A, 0));
        pass(1);
    }
    SAME(segments(), 1);
    SAME(one->state, TIP_OPEN);
}

static void urgent(void) {  // the data of it is data like any other
    open_();
    seg_t g = in(HIS + 1, isn + 1, A | 32, 100);
    g.urgent = 10;
    send_segment(g);
    g.seq += 100;
    g.urgent = 50000;
    send_segment(g);
    SAME(take_all(one, HIS + 1), 200);
}

static void window(void) {
    open_();
    uint32_t end = 0, seq = HIS + 1;
    for (;;) {  // nobody reads
        rounds();
        end = segment(-1).flags ? segment(-1).ack + segment(-1).window : end;
        forget_sent();
        if (one->rcv_nxt == one->rcv_adv)
            break;
        uint32_t n = least(one->rcv_adv - seq, 1460);
        send_segment(in(seq, isn + 1, A, n));
        seq += n;
    }
    SAME(one->held, TIP_WINDOW);
    pass(100);
    forget_sent();
    SAME(end, seq);
    send_segment(in(seq, isn + 1, A, 1));  // his probe
    GIVES(A, isn + 1, seq, 0);
    SAME(one->rcv_nxt, seq);
    put(one, 10);
    send_segment(in(seq, isn + 1, A, 0));  // he can still acknowledge
    GIVES(A, isn + 1, seq, 10);
    send_segment(in(seq, isn + 11, A, 1));
    GIVES(A, isn + 11, seq, 0);
    SAME(one->una, isn + 11);
    tip_read(one, 100);
    GIVES_NOTHING();
    tip_read(one, 1360);  // one packet is free
    rounds();
    SAME(segment(-1).window, TIP_MSS);
    forget_sent();
    tip_read(one, 1460);  // not worth a segment
    GIVES_NOTHING();
    tip_read(one, 1460);
    rounds();
    SAME(segment(-1).window, 3 * TIP_MSS);
}

static void their_window_(void) {
    open_();
    seg_t g = in(HIS + 1, isn + 1, A, 0);
    g.window = 0;
    send_segment(g);
    put(one, 1000);
    GIVES_NOTHING();
    uint32_t start = tip.now, last = start, probes = 0;
    while (tip.now - start < 400000) {  // he says 0 for a long time, and is asked again and again
        pass(1);
        if (sents && !segments())
            send_arp_answer(THEM, their_mac);
        if (!segments())
            continue;
        GIVES(A, isn + 1, HIS + 1, 1);
        SAME(tip.now - last <= 10000, true);
        last = tip.now;
        probes++;
        send_segment(g);
    }
    SAME(probes > 40 && probes < 60, true);
    SAME(one->state, TIP_OPEN);
    g.window = 300;  // opens a little. That is not worth a segment at once, but he may have no more
    send_segment(g);
    GIVES_NOTHING();
    pass(202);
    GIVES(A, isn + 1, HIS + 1, 300);
    g.window = 0;
    g.ack += 300;
    send_segment(g);
    GIVES_NOTHING();
    g.window = 5000;
    send_segment(g);
    GIVES(A, isn + 301, HIS + 1, 536);
    g.window = 0;  // he takes it back
    g.ack += 536;
    send_segment(g);
    GIVES_NOTHING();
    pass(100100);
    SAME(one->state, TIP_OVER);  // and is gone
    SAME(one->error, TIP_TIMEOUT);
}

static void nagle(void) {
    open_();
    put(one, 10);
    GIVES(A, isn + 1, HIS + 1, 10);
    put(one, 10);
    GIVES_NOTHING();
    put(one, 530);  // a full segment
    GIVES(A, isn + 11, HIS + 1, 536);
    send_segment(in(HIS + 1, isn + 11, A, 0));
    GIVES_NOTHING();
    send_segment(in(HIS + 1, isn + 547, A, 0));
    GIVES(A, isn + 547, HIS + 1, 4);
    one->hurries = true;
    put(one, 1);
    GIVES(A, isn + 551, HIS + 1, 1);
    one->hurries = false;
    put(one, 2);
    GIVES_NOTHING();
    one->nodelay = true;
    rounds();
    GIVES(A, isn + 552, HIS + 1, 2);
    put(one, 3);
    GIVES(A, isn + 554, HIS + 1, 3);
    put(one, 20);
    tip_end(one);
    GIVES(F | A, isn + 557, HIS + 1, 20);
}

static void written_in_pieces(void) {  // more follows, so only full segments go, and no timer runs for the rest
    open_();
    one->more = true;
    put(one, 100);
    GIVES_NOTHING();
    tip.now += 5000;
    GIVES_NOTHING();
    put(one, 500);
    GIVES(A, isn + 1, HIS + 1, 536);
    send_segment(in(HIS + 1, isn + 537, A, 0));
    tip.now += 5000;
    GIVES_NOTHING();
    one->nodelay = true;
    GIVES_NOTHING();
    one->more = false;
    GIVES(A, isn + 537, HIS + 1, 64);
    send_segment(in(HIS + 1, isn + 601, A, 0));
    one->more = true;
    put(one, 7);
    GIVES_NOTHING();
    tip_end(one);  // nothing follows after all
    GIVES(F | A, isn + 601, HIS + 1, 7);
}

static uint32_t full_flight(uint32_t n) {  // n segments of 536 bytes are on their way
    open_();
    one->cwnd = 65535;
    put(one, n * 536);
    rounds();
    SAME(segments(), n);
    forget_sent();
    return isn + 1;
}

static void lost(void) {
    uint32_t seq = full_flight(8);  // three ACKs for the same byte
    for (int i = 0; i < 2; i++)
        send_segment(in(HIS + 1, seq, A, 0));
    GIVES_NOTHING();
    send_segment(in(HIS + 1, seq, A, 0));
    GIVES(A, seq, HIS + 1, 536);
    send_segment(in(HIS + 1, seq + 3 * 536, A, 0));  // another one is missing: at once
    GIVES(A, seq + 3 * 536, HIS + 1, 536);
    SAME(one->recovers, true);
    send_segment(in(HIS + 1, seq + 8 * 536, A, 0));
    SAME(one->recovers, false);
    SAME(one->una, one->ready);

    seq = full_flight(2);  // few segments: one is enough
    send_segment(in(HIS + 1, seq, A, 0));
    GIVES(A, seq, HIS + 1, 536);
    seq = full_flight(4);
    send_segment(in(HIS + 1, seq, A, 0));
    GIVES_NOTHING();
    send_segment(in(HIS + 1, seq, A, 0));
    GIVES(A, seq, HIS + 1, 536);

    seq = full_flight(4);  // what looks like one but is none: another window, or data
    for (int i = 0; i < 9; i++) {
        seg_t g = in(HIS + 1, seq, A, 0);
        g.window = 9000 + i;
        send_segment(g);
    }
    send_segment(in(HIS + 1, seq, A, 10));
    send_segment(in(HIS + 11, seq, A, 10));
    send_segment(in(HIS + 21, seq, A, 10));
    GIVES_NOTHING();

    seq = full_flight(4);  // the last one goes again soon, then the timer, with longer and longer times
    uint32_t start = tip.now, times[20], n = 0;
    while (one->state == TIP_OPEN) {
        pass(1);
        uint32_t k = segments();
        if (!k)
            continue;
        got_t g = segment(-1);
        times[n++] = tip.now - start;
        if (!(g.flags & R))
            SAME(g.seq, n == 1 ? seq + 3 * 536 : seq);
        forget_sent();
    }
    SAME(times[0] < 30, true);
    SAME(times[1] - times[0] >= 200 && times[1] - times[0] < 220, true);
    for (uint32_t i = 2; i + 1 < n && i < 9; i++)
        SAME((times[i] - times[i - 1] + 20) / (times[i - 1] - times[i - 2]), 2);
    SAME(one->error, TIP_TIMEOUT);
    SAME(tip.now - start >= 100000 && tip.now - start < 101000, true);

    seq = full_flight(4);  // but data that was not sent yet is better than the last segment once more
    put(one, 100);
    GIVES_NOTHING();
    pass(30);
    GIVES(A, seq + 4 * 536, HIS + 1, 100);
    send_segment(in(HIS + 1, seq, A, 0));  // one answer to it tells that the first one is lost
    GIVES(A, seq, HIS + 1, 536);
}

static uint32_t until_sent(void) {
    uint32_t start = tip.now;
    while (!segments() && tip.now - start < 100000)
        pass(1);
    forget_sent();
    return tip.now - start;
}

static void round_trip(void) {  // RFC 6298, with our minimum on top of the round trip
    request_();
    pass(100);
    send_segment(in(HIS, isn + 1, S | A, 0));
    GIVES(A, isn + 1, HIS + 1, 0);
    SAME(one->rto, 100 + 200);
    put(one, 100);
    GIVES(A, isn + 1, HIS + 1, 100);
    pass(299);
    send_segment(in(HIS + 1, isn + 101, A, 0));
    SAME(one->rto, (800 + 199) / 8 + 200 - 50 + 199);
    uint32_t rto = one->rto;
    put(one, 100);
    GIVES(A, isn + 101, HIS + 1, 100);
    SAME(until_sent(), rto);
    SAME(until_sent(), 2 * rto);
    SAME(until_sent(), 4 * rto);
    send_segment(in(HIS + 1, isn + 201, A, 0));  // for which of them? It is not measured
    SAME(one->rto, rto);
    SAME(one->tries, 0);
}

static void keepalive(void) {
    open_();
    one->keepalive = true;
    pass(7199000);
    SAME(segments(), 0);
    pass(1000);  // his address is to be found out again
    send_arp_answer(THEM, their_mac);
    GIVES(A, isn, HIS + 1, 0);
    send_segment(in(HIS + 1, isn + 1, A, 0));
    pass(200000);
    GIVES_NOTHING();
    pass(7200000 - 200000);
    uint32_t start = tip.now, n = 0;
    while (one->state == TIP_OPEN) {
        pass(1);
        if (sents > segments())
            send_arp_answer(THEM, their_mac);
        n += segments();
        forget_sent();
    }
    SAME(n, 9);
    SAME((tip.now - start) / 1000, 9 * 75);
    SAME(one->error, TIP_TIMEOUT);
}

static void no_memory(void) {  // for frames: everything goes on when there is some again
    open_();
    no_frames = true;
    put(one, 1000);
    send_segment(in(HIS + 1, isn + 1, A, 1000));
    pass(3000);
    no_frames = false;
    SAME(segments(), 0);
    rounds();
    SAME(segments() >= 1, true);
    SAME(segment(0).ack, HIS + 1001);
    send_segment(in(HIS + 1001, isn + 537, A, 0));
    pass(1000);
    send_segment(in(HIS + 1001, isn + 1001, A, 0));
    SAME(one->una, one->ready);
}

static void share(void) {  // nobody reads in the other connections, and one still goes on
    listen_();
    tip_forget(&tip.sockets[TIP_SOCKETS - 1]);
    for (uint32_t i = 0; i < TIP_SOCKETS; i++) {
        tip_reserve(&tip.sockets[i], 0, 80, false, true);
        tip_connect(&tip.sockets[i], THEM, 4000 + i);
        rounds();
        send_arp_answer(THEM, their_mac);
        rounds();
        seg_t g = in(HIS, isn + 1, S | A, 0);
        g.from_port += i;
        send_segment(g);
    }
    for (uint32_t round = 0; round < 50; round++)
        for (uint32_t i = 0; i < TIP_SOCKETS - 1; i++) {
            tip_socket_t *s = &tip.sockets[i];
            uint32_t n = 1;
            while (tip_space(s, &n))
                tip_written(s, n);
            seg_t g = in(s->rcv_nxt, s->una, A, least(s->rcv_adv - s->rcv_nxt, 1460));
            g.from_port += i;
            send_segment(g);
            pass(1);
            forget_sent();
        }
    for (uint32_t i = 0; i < TIP_SOCKETS - 1; i++)
        SAME(tip.sockets[i].held >= TIP_SHARE_PACKETS && tip.sockets[i].sending >= TIP_SHARE_PARTS, true);
    tip_socket_t *s = &tip.sockets[TIP_SOCKETS - 1];
    for (uint32_t i = 0, seq = HIS + 1; i < 100; i++) {
        SAME(s->rcv_adv - s->rcv_nxt >= TIP_SHARE_PACKETS * TIP_MSS, true);
        seg_t g = in(seq, isn + 1 + i * 100, A, 1460);
        g.from_port += TIP_SOCKETS - 1;
        send_segment(g);
        seq += 1460;
        SAME(take_all(s, seq - 1460), 1460);
        put(s, 100);
        rounds();
        SAME(segment(-1).bytes, 100);
        forget_sent();
    }
}

// Its window is closed and others have taken all memory. When its program has read, its share makes room, and the other side hears that
static void closed_by_others(void) {
    open_();
    for (uint32_t seq = HIS + 1; one->rcv_nxt != one->rcv_adv; seq += TIP_MSS) {
        send_segment(in(seq, isn + 1, A, TIP_MSS));
        rounds();
    }
    for (uint32_t i = 1, n; i < TIP_SOCKETS; i++) {
        tip_reserve(&tip.sockets[i], 0, 90 + i, false, true);
        while (tip_grant(&tip.sockets[i], TIP_WHOLE, &n)) {
        }
    }
    pass(100);
    SAME(segment(-1).window, 0);
    forget_sent();
    while (one->rx)
        tip_read(one, one->rx->bytes);
    rounds();
    SAME(segments(), 1);
    SAME(segment(-1).window >= TIP_SHARE_PACKETS * TIP_MSS, true);
}

// ---- Below TCP -----------------------------------------------------------------------------------

static void lent_blocks(void) {  // somebody else writes into them, and may do so at any time
    open_();
    one->lent = true;
    uint32_t n;
    uint8_t *first = tip_grant(one, 1, &n), *second = tip_grant(one, TIP_PART, &n);
    SAME(n, TIP_PART);
    memset(first, 'a', TIP_PART);
    memset(second, 'b', 10);
    tip_written(one, TIP_PART + 10);
    rounds();
    SAME(segment(-1).bytes, TIP_PART + 10);
    SAME(segment(-1).data[TIP_PART - 1], 'a');
    SAME(segment(-1).data[TIP_PART], 'b');
    send_segment(in(HIS + 1, isn + 1 + TIP_PART + 10, A, 0));
    SAME(one->sending, 1);  // the second one still has room
    SAME(tip_space(one, &n) == second + 10, true);
    SAME(n, TIP_PART - 10);
    forget_sent();
    memset(second + 10, 'c', 50);
    tip_written(one, 50);
    rounds();
    SAME(segment(-1).bytes, 50);
    SAME(segment(-1).data[0], 'c');
    send_segment(in(HIS + 1, isn + 1 + TIP_PART + 150, R, 0));
    SAME(one->state, TIP_OVER);
    SAME(one->sending, 1);  // nobody else gets it before the writer knows
    tip_close(one);
    SAME(one->sending, 0);
}

// The other bytes are the pattern too. Cut and acknowledged at every place
static void inserted(void) {
    enum { BEFORE_ = 20, INSIDE = 31, AFTER = 20, ALL = BEFORE_ + INSIDE + AFTER };
    for (uint32_t mss = 1; mss <= ALL; mss += 7)
        for (uint32_t cut = 0; cut <= ALL; cut++) {
            open_();
            one->lent = true;
            one->nodelay = true;
            uint8_t with[INSIDE], got[ALL];
            put(one, BEFORE_);
            for (uint32_t i = 0; i < INSIDE; i++)
                with[i] = byte_at(one->ready + i);
            SAME(tip_insert(one, with, INSIDE), true);
            SAME(tip_insert(one, with, 1), false);
            put(one, AFTER);
            for (uint32_t at = 0; at < ALL; at += mss)
                tip_copy_out(one, at, got + at, least(mss, ALL - at));
            for (uint32_t i = 0; i < ALL; i++)
                SAME(got[i], byte_at(isn + 1 + i));
            rounds();
            forget_sent();
            send_segment(in(HIS + 1, isn + 1 + cut, A, 0));
            tip_copy_out(one, 0, got, ALL - cut);
            for (uint32_t i = 0; i < ALL - cut; i++)
                SAME(got[i], byte_at(isn + 1 + cut + i));
            send_segment(in(HIS + 1, isn + 1 + ALL, A, 0));
            SAME(one->una == one->ready && !one->inserted, true);
            SAME(tip_insert(one, with, INSIDE), true);
            send_segment(in(HIS + 1, isn + 1 + ALL, R | A, 0));
            SAME(one->state, TIP_OVER);
        }
}

static void broken(void) {  // what was received before can still be read
    open_();
    send_segment(in(HIS + 1, isn + 1, A, 50));
    forget_sent();
    tip_break(one);
    GIVES(R | A, isn + 1, HIS + 51, 0);
    SAME(one->state, TIP_OVER);
    SAME(one->error, TIP_RESET);
    SAME(take_all(one, HIS + 1), 50);
}

static void fair(void) {  // what one, two and all sockets get to send
    listen_();
    uint32_t others = TIP_SOCKETS - 1, n;
    uint32_t rest = TIP_PARTS * (TIP_BLOCKS - TIP_RADIO - (TIP_LENT ? 0 : others * TIP_SHARE_PACKETS)) - others * TIP_SHARE_PARTS;
    for (uint32_t users = 1; users < TIP_SOCKETS; users++) {
        for (uint32_t i = 0; i < users; i++) {
            tip_reserve(&tip.sockets[i], 0, 0, false, false);
            tip_connect(&tip.sockets[i], THEM, 4000);
        }
        for (uint32_t k = 0; k < TIP_SENDING; k++)
            for (uint32_t i = 0; i < users; i++)
                tip_grant(&tip.sockets[i], 1, &n);
        invariants();
        for (uint32_t i = 0; i < users; i++) {
            double want = least(TIP_SHARE_PARTS + 3.0 * rest / (3 * users + 1), TIP_SENDING);
            SAME(tip.sockets[i].sending > want - 1.5 && tip.sockets[i].sending < want + 1.5, true);
        }
        for (uint32_t i = 0; i < users; i++)
            tip_forget(&tip.sockets[i]);
    }
}

static void blocks(void) {  // whole ones and parts, and a full datagram when others have taken what they can
    open_();
    uint32_t n;
    for (uint32_t wanted = 1; wanted <= 3000; wanted += 511) {
        uint32_t was = one->parts;
        SAME(tip_grant(one, wanted, &n) != NULL, true);
        SAME(n, wanted > TIP_PART ? TIP_WHOLE : TIP_PART);
        SAME(one->parts - was, wanted > TIP_PART ? TIP_PARTS : 1);
        if (one->sending == 4)
            tip_forget(one);
    }
    open_();
    for (uint32_t i = 1; i < TIP_SOCKETS - 2; i++) {
        tip_reserve(&tip.sockets[i], 0, 0, false, false);
        tip_connect(&tip.sockets[i], THEM, 4000);
        while (tip_grant(&tip.sockets[i], i % 2 ? TIP_WHOLE : 1, &n))
            invariants();
    }
    for (uint32_t i = 0; i < TIP_TO_RECEIVE; i++)
        send_segment(in(one->rcv_nxt, isn + 1, A, least(one->rcv_adv - one->rcv_nxt, 1460)));
    tip_socket_t *u = &tip.sockets[TIP_SOCKETS - 1];
    tip_forget(u);
    tip_reserve(u, 0, 700, true, false);
    for (uint32_t wanted = 1472, got = 0; tip_may_send(u, wanted - got) && got < wanted; got += n)
        SAME(tip_grant(u, wanted - got, &n) != NULL, true);
    invariants();
}

static void last_block(void) {  // new data goes into a block of which the first part is acknowledged
    open_();
    one->nodelay = true;
    put(one, 100);
    GIVES(A, isn + 1, HIS + 1, 100);
    put(one, 200);
    GIVES(A, isn + 101, HIS + 1, 200);
    send_segment(in(HIS + 1, isn + 101, A, 0));
    SAME(one->sending, 1);
    put(one, 300);
    GIVES(A, isn + 301, HIS + 1, 300);
    SAME(one->sending, 2);
    send_segment(in(HIS + 1, isn + 601, A, 0));
    SAME(one->sending, 0);
}

static uint32_t word(const uint8_t *p) {
    uint32_t w;
    memcpy(&w, p, 4);
    return w;
}

// Nobody reads. What the window allows has to find its memory, whatever the size of the segments: else it is thrown away
// until somebody reads, and what the other side says behind it, too
static void short_segments(void) {
    for (uint32_t size = 1; size < TIP_MSS; size += size < 8 ? 7 : 131) {
        open_();
        uint32_t at = HIS + 1, lost = tip.no_room;
        for (uint32_t i = 0; after(one->rcv_adv, at) > 0; i++) {
            uint32_t n = least(i % 3 ? size : 1 + i * 37 % TIP_MSS, one->rcv_adv - at);
            send_segment(in(at, isn + 1, A, n));
            at += n;
            if (i % 5 == 0)
                pass(1);
        }
        SAME(tip.no_room, lost);
        SAME(one->rcv_nxt, at);
        SAME(take_all(one, HIS + 1), at - HIS - 1);
        pass(50);
        MUST(after(one->rcv_adv, at) >= 2 * TIP_MSS);
        SAME((one->rcv_adv - HIS - 1) % TIP_MSS, 0);  // its edge never splits a full segment of a stream that began with one
    }
}

static void udp(void) {
    begin_test();
    uint8_t f[1600], *to;
    tip_reserve(one, 0, 700, true, false);
    SAME(tip_reserve(&tip.sockets[1], 0, 700, true, false), false);
    receive(f, datagram(f, NULL, THEM, US, 9, 700, 100));
    receive(f, datagram(f, NULL, THEM, 0xffffffff, 10, 700, 0));
    receive(f, datagram(f, NULL, THEM, 0xff00000a, 11, 700, 1472));
    receive(f, datagram(f, NULL, THEM, US, 9, 701, 100));
    SAME(one->held, 2);  // the second one is in the packet of the first
    SAME(one->rx->ip, THEM);
    SAME(one->rx->port, 9);
    SAME(one->rx->bytes, 100);
    SAME(tip_piece_data(one->rx)[99], 99);
    tip_read_datagram(one);
    SAME(one->rx->bytes, 0);
    SAME(one->rx->next->bytes, 1472);
    for (uint32_t i = 0; i < 100; i++)
        receive(f, datagram(f, NULL, THEM, US, 9, 700, 100));
    SAME(one->held <= TIP_TO_RECEIVE, true);
    SAME(tip.no_room > 0, true);

    forget_sent();
    uint32_t n = 5;
    to = tip_space(one, &n);
    memcpy(to, "hello", 5);
    tip_written(one, 5);
    SAME(tip_send_datagram(one, THEM, 77, 5), TIP_LATER);  // asks for the address first
    SAME(sents, 1);
    send_arp_answer(THEM, their_mac);
    SAME(tip_send_datagram(one, THEM, 77, 5), TIP_SENT);
    SAME(sent[1].bytes, 47);
    SAME(memcmp(sent[1].data, their_mac, 6), 0);
    SAME(memcmp(sent[1].data + 42, "hello", 5), 0);
    SAME(one->sending, 0);
    tip_space(one, &n);
    tip_written(one, 5);
    SAME(tip_send_datagram(one, 0xffffffff, 77, 5), TIP_SENT);
    SAME(sent[2].data[0], 0xff);
    tip_space(one, &n);
    tip_written(one, 5);
    SAME(tip_send_datagram(one, 0xfb0000e0, 77, 5), TIP_SENT);
    SAME(memcmp(sent[3].data, "\1\0\x5e\0\0\xfb", 6), 0);
    tip_space(one, &n);
    tip_written(one, 5);
    forget_sent();
    SAME(tip_send_datagram(one, OUTSIDE, 77, 5), TIP_LATER);  // asks for the gateway
    SAME(word(sent[0].data + 38), GATEWAY);
    pass(4500);
    SAME(sents, 4);
    SAME(tip_send_datagram(one, OUTSIDE, 77, 5), TIP_NO_HOST);
    SAME(one->sending, 0);
}

static uint32_t waiting(const tip_socket_t *s) {
    uint32_t n = 0;
    for (const tip_piece_t *p = s->rx; p; p = p->next)
        n++;
    return n;
}

static void udp_filters(void) {
    begin_test();
    uint8_t f[1600];
    tip_socket_t *two = &tip.sockets[1];
    tip_reserve(one, 0, 700, true, false);
    tip_reserve(two, 0, 700, true, true);
    two->ends.to_ip = THEM;  // connected
    two->ends.to_port = 9;
    receive(f, datagram(f, NULL, THEM, US, 9, 700, 10));
    SAME(waiting(two), 1);
    receive(f, datagram(f, NULL, THEM, US, 10, 700, 10));
    receive(f, datagram(f, NULL, THEM + (1 << 24), US, 9, 700, 10));
    SAME(waiting(one), 2);
    receive(f, datagram(f, NULL, THEM, US + (7 << 24), 9, 700, 10));  // not for us
    receive(f, datagram(f, NULL, THEM, 0xff01000a, 9, 700, 10));
    receive(f, datagram(f, NULL, THEM, US, 0, 700, 10));
    for (uint32_t bytes = 0; bytes < 40; bytes++) {  // its length is wrong
        uint32_t n = datagram(f, NULL, THEM, US, 9, 700, 10);
        f[39] = bytes;
        memset(f + 40, 0, 2);  // no checksum
        if (bytes < 8 || bytes > 18)
            receive(f, n);
    }
    uint32_t n = datagram(f, NULL, THEM, US, 9, 700, 10);
    f[50] ^= 1;
    receive(f, n);
    SAME(waiting(one) + waiting(two), 3);
    memset(f + 40, 0, 2);
    receive(f, n);
    SAME(waiting(two), 2);
    tip_address(0, 0, 0, 0);  // without an address, as DHCP needs it
    receive(f, datagram(f, NULL, THEM, US, 10, 700, 10));
    SAME(waiting(one), 3);
}

static void small_datagrams(void) {  // share packets, and do not take those that a connection was promised
    uint8_t f[1600];
    open_();
    tip_socket_t *udp = &tip.sockets[1];
    tip_reserve(udp, 0, 700, true, false);
    uint32_t taken = 0, read = 0;
    for (uint32_t i = 0; i < 3000; i++) {
        uint32_t was = tip.no_room, n = i % 97;
        receive(f, datagram(f, NULL, THEM, US, 1000 + i, 700, n));
        if (tip.no_room != was)
            break;
        taken++;
    }
    SAME(taken > 100, true);
    SAME(udp->held, TIP_WINDOW);
    for (; udp->rx; read++) {
        SAME(udp->rx->port, 1000 + read);
        SAME(udp->rx->bytes, read % 97);
        for (uint32_t i = 0; i < udp->rx->bytes; i++)
            SAME(tip_piece_data(udp->rx)[i], i);
        tip_read_datagram(udp);
    }
    SAME(read, taken);
    SAME(udp->held, 0);
    for (uint32_t k = 1; k < TIP_SOCKETS - 1; k++) {  // all others are full of large ones
        if (k > 1)
            tip_reserve(&tip.sockets[k], 0, 699 + k, true, false);
        for (uint32_t i = 0; i < TIP_TO_RECEIVE; i++)
            receive(f, datagram(f, NULL, THEM, US, 9, 699 + k, 1472));
        SAME(tip.sockets[k].held >= TIP_SHARE_PACKETS, true);
    }
    uint32_t seq = HIS + 1, was = tip.no_room, end = one->rcv_adv;
    while (after(end, seq) > 0) {
        uint32_t n = least(end - seq, TIP_MSS);
        send_segment(in(seq, isn + 1, A, n));
        seq += n;
    }
    SAME(tip.no_room, was);
    SAME(one->rcv_nxt, end);
}

static void nets(void) {  // an access point next to the station
    enum { AP = 0x0104a8c0, GUEST = 0x0204a8c0 };
    const uint8_t *mac;
    begin_test();
    tip_address(1, AP, MASK, 0);
    SAME(tip_net_for(GUEST), 1);
    SAME(tip_net_for(THEM), 0);
    SAME(tip_net_for(OUTSIDE), 0);
    forget_sent();
    tip_reserve(one, 0, 80, false, false);
    tip_connect(one, GUEST, 4000);
    rounds();
    SAME(one->ends.ip, AP);
    SAME(sents, 1);
    SAME(sent[0].net, 1);
    SAME(tip_mac(1, OUTSIDE, &mac), TIP_NO_HOST);  // it has no gateway
    tip_address(0, US + (5 << 24), MASK, GATEWAY);
    SAME(one->state, TIP_CONNECTS);
    tip_address(1, AP + (1 << 24), MASK, 0);
    SAME(one->state, TIP_OVER);
    tip_address(1, 0, 0, 0);
    SAME(tip_net_for(GUEST), 0);
}

// The radio has no place for a while: answers wait for one, as nobody sends them again
static void full_queue(void) {
    uint8_t ask[200] = {0};
    ask[34] = 8;
    uint16_t sum = tip_sum_end(tip_sum(0, ask + 34, 64));
    memcpy(ask + 36, &sum, 2);
    uint32_t n = make_ip(ask, THEM, US, IP_ICMP, 64), most = 0;
    begin_test();
    no_frames = true;
    send_arp(THEM, their_mac, 1);
    for (uint32_t i = 1; i < 3; i++) {
        ask[40] = i;  // number of the ping
        memset(ask + 36, 0, 2);
        sum = tip_sum_end(tip_sum(0, ask + 34, 64));
        memcpy(ask + 36, &sum, 2);
        receive(ask, n);
    }
    SAME(sents, 0);
    SAME(tip.answers_waiting, 3);
    pass(100);
    no_frames = false;
    receive(ask, n);  // behind the others
    SAME(sents, 0);
    rounds();
    SAME(sents, 4);
    SAME(tip.answers_waiting, 0);
    SAME(memcmp(sent[0].data, their_mac, 6), 0);
    SAME(sent[0].data[21], 2);
    SAME(memcmp(sent[0].data + 32, their_mac, 6), 0);
    for (uint32_t i = 1; i < 4; i++)
        SAME(sent[i].data[40], i < 3 ? i : 2);
    SAME(tip.answers_lost, 0);
    no_frames = true;  // too long, and too many
    for (uint32_t i = 0; i < TIP_ANSWERS_WAIT + 3; i++)
        receive(ask, n);
    most = tip.answers_waiting;
    MUST(most > 3 && most <= TIP_ANSWERS_WAIT);
    SAME(tip.answers_lost, TIP_ANSWERS_WAIT + 3 - most);
    pass(300);
    SAME(tip.answers_waiting, 0);
    SAME(tip.answers_lost, TIP_ANSWERS_WAIT + 3);
    no_frames = false;
}

static void arp(void) {
    static const uint8_t other[6] = {2, 0, 0, 0, 0, 9};
    const uint8_t *mac;
    begin_test();
    send_arp_answer(THEM, their_mac);  // nobody has asked
    SAME(tip_mac(0, THEM, &mac), TIP_LATER);
    send_arp_answer(THEM, their_mac);
    send_arp_answer(THEM, other);  // the second answer within a second
    SAME(tip_mac(0, THEM, &mac), TIP_SENT);
    SAME(memcmp(mac, their_mac, 6), 0);
    pass(2000);
    send_arp_answer(THEM, other);  // it has moved
    tip_mac(0, THEM, &mac);
    SAME(memcmp(mac, other, 6), 0);
    for (uint32_t i = 0; i < 20; i++)
        tip_mac(0, THEM + ((i + 1) << 24), &mac);
    forget_sent();
    uint8_t f[42] = {0};  // somebody asks for us
    memset(f, 0xff, 6);
    memcpy(f + 6, other, 6);
    memcpy(f + 12, "\x08\x06\0\1\x08\0\6\4\0\1", 10);
    memcpy(f + 22, other, 6);
    memcpy(f + 28, &(uint32_t){THEM}, 4);
    memcpy(f + 38, &(uint32_t){US}, 4);
    receive(f, sizeof f);
    SAME(sents, 1);
    SAME(memcmp(sent[0].data, other, 6), 0);
    SAME(sent[0].data[21], 2);
    SAME(word(sent[0].data + 28), US);
    for (uint32_t i = 14; i < 20; i++) {  // another kind of question
        f[i] ^= 2;
        receive(f, sizeof f);
        f[i] ^= 2;
    }
    f[41] = 77;
    receive(f, sizeof f);
    SAME(sents, 1);
    begin_test();  // an address far away may end like the one for everybody here
    SAME(tip_mac(0, OUTSIDE | 0xff000000, &mac), TIP_LATER);
    send_arp_answer(GATEWAY, their_mac);
    SAME(tip_mac(0, OUTSIDE | 0xff000000, &mac), TIP_SENT);
    SAME(memcmp(mac, their_mac, 6), 0);
    SAME(tip_mac(0, US | 0xff000000, &mac), TIP_SENT);
    SAME(mac[0], 0xff);
    tip_address(0, 0, 0, 0);  // before DHCP
    SAME(tip_mac(0, 0xffffffff, &mac), TIP_SENT);
    SAME(mac[0], 0xff);
    SAME(tip_mac(0, OUTSIDE | 0xff000000, &mac), TIP_NO_HOST);
    begin_test();
    tip_mac(0, THEM, &mac);
    send_arp_answer(THEM, their_mac);
    for (uint32_t i = 0; i < 20; i++) {  // more than the table has: the one in use stays
        pass(1);
        SAME(tip_mac(0, THEM, &mac), TIP_SENT);
        pass(1);
        tip_mac(0, THEM + ((i + 1) << 24), &mac);
    }
    begin_test();
    tip_mac(0, THEM, &mac);
    send_arp_answer(THEM, their_mac);
    forget_sent();
    for (uint32_t i = 0; i < 400; i++) {  // old but in use: asks again, and goes on with the old one
        pass(1000);
        SAME(tip_mac(0, THEM, &mac), i < 303 ? TIP_SENT : tip_mac(0, THEM, &mac));
        if (i == 302)
            send_arp_answer(THEM, their_mac);
    }
    SAME(tip_mac(0, THEM, &mac), TIP_SENT);
    SAME(sents > 1 && sents < 5, true);
}

static void below(void) {  // what is no good IP
    begin_test();
    uint8_t f[1600], g[1600];
    uint32_t n = 34 + 8 + 56;
    memset(f, 0, sizeof f);
    f[34] = 8;
    f[38] = 0x12;
    for (int i = 42; i < 98; i++)
        f[i] = i;
    uint16_t sum = tip_sum_end(tip_sum(0, f + 34, 64));
    memcpy(f + 36, &sum, 2);
    make_ip(f, THEM, US, IP_ICMP, 64);
    receive(f, n);
    SAME(sents, 1);
    SAME(sent[0].bytes, n);
    SAME(memcmp(sent[0].data + 38, f + 38, 60), 0);
    SAME(sent[0].data[34], 0);
    SAME(tip_sum_end(tip_sum(0, sent[0].data + 34, 64)), 0);
    receive(f, n + 100);  // Ethernet may fill up a frame
    SAME(sents, 2);
    SAME(sent[1].bytes, n);
    static const struct {
        int at, value;
        bool sum;  // the checksum of the header is right again
    } bad[] = {{14, 0x65, 1}, {14, 0x44, 1}, {14, 0x4f, 1}, {17, 200, 1}, {17, 10, 1}, {16, 9, 1}, {20, 0x20, 1}, {21, 5, 1},
               {26, 1, 0}, {23, 99, 1}, {26, 0xe0, 1}, {26, 0xff, 1}, {29, 255, 1}, {29, 1, 1}, {33, 3, 1}, {60, 0, 1}, {34, 9, 0}, {12, 9, 1}};
    for (uint32_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        memcpy(g, f, sizeof f);
        g[bad[i].at] = bad[i].value;
        if (bad[i].sum) {
            memset(g + 24, 0, 2);
            sum = tip_sum_end(tip_sum(0, g + 14, 20));
            memcpy(g + 24, &sum, 2);
        }
        receive(g, n);
        SAME(sents, 2);
    }
    for (uint32_t i = 0; i < n; i++)
        receive(f, i);
    SAME(sents, 2);
    make_ip(f, THEM, 0xffffffff, IP_ICMP, 64);
    receive(f, n);  // no answer to a broadcast
    SAME(sents, 2);
    memmove(f + 14 + 20 + 4, f + 34, 64);  // with options
    memset(f + 34, 1, 4);
    ip_t *h = (ip_t *)(f + 14);
    *h = (ip_t){0x46, 0, swap16(88), 0, 0, 64, IP_ICMP, 0, THEM, US};
    h->sum = tip_sum_end(tip_sum(0, h, 24));
    memcpy(f, our_mac, 6);
    receive(f, n + 4);
    SAME(sents, 3);
    for (uint32_t n = 0; n < 300; n++)  // checksums against a simple one
        for (uint32_t start = 0; start < 4; start++) {
            uint64_t s = 0x1234;
            for (uint32_t i = 0; i < n; i++)
                s += (uint32_t)g[start + i] << (i & 1 ? 8 : 0);
            while (s >> 16)
                s = (s & 0xffff) + (s >> 16);
            SAME(tip_sum_end(tip_sum(0x1234, g + start, n)), (uint16_t)~s);
        }
    memset(g, 0xff, sizeof g);
    SAME(tip_sum_end(tip_sum(0x1ffff, g, 1500)), tip_sum_end(0x1ffff));
}

static void address(void) {
    open_();
    tip_address(0, 0, 0, 0);  // the network is gone for a moment
    put(one, 100);
    pass(3000);
    SAME(one->state, TIP_OPEN);
    tip_address(0, US, MASK, GATEWAY);
    pass(10);
    send_arp_answer(THEM, their_mac);
    forget_sent();
    pass(3000);
    SAME(segment(-1).bytes, 100);
    tip_address(0, US + (5 << 24), MASK, GATEWAY);  // another address
    SAME(one->state, TIP_OVER);
}

static const struct {
    const char *name;
    void (*run)(void);
} tests[] = {{"handshakes", handshakes}, {"requests", requests}, {"both_at_once", both_at_once}, {"ends", ends},
             {"all_segments", all_segments}, {"no_connection", no_connection}, {"half_open", half_open}, {"line", line}, {"flood", flood},
             {"line_of_requests", line_of_requests}, {"place_after_all", place_after_all}, {"fair_line", fair_line}, {"waits", waits}, {"aborts", aborts}, {"round_trip", round_trip}, {"order", order}, {"small_ones", small_ones}, {"gap_makes_room", gap_makes_room},
             {"acks", acks}, {"old_numbers", old_numbers}, {"blind", blind}, {"urgent", urgent}, {"window", window}, {"their_window", their_window_},
             {"nagle", nagle}, {"written_in_pieces", written_in_pieces}, {"lost", lost}, {"keepalive", keepalive}, {"no_memory", no_memory}, {"share", share}, {"closed_by_others", closed_by_others}, {"fair", fair}, {"lent_blocks", lent_blocks},
             {"last_block", last_block}, {"small_datagrams", small_datagrams},
             {"inserted", inserted}, {"broken", broken}, {"short_segments", short_segments}, {"udp", udp}, {"udp_filters", udp_filters}, {"nets", nets}, {"arp", arp}, {"full_queue", full_queue}, {"below", below}, {"address", address}};

int main(int n, char **a) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    for (uint32_t i = 0; i < sizeof tests / sizeof *tests; i++) {
        if (n > 1 && strcmp(a[1], tests[i].name))
            continue;
        if (n > 1 || getenv("TELL"))
            printf("%s\n", tests[i].name);
        tests[i].run();
    }
    begin_test();
    free(frame);
}
