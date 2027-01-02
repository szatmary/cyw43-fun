// The shared memory of our TCP/IP under load: pool steps [seed]. Connections, TLS records, datagrams and pings at random,
// with programs that do not read, and servers that send nothing or acknowledge nothing for a while. Whatever the others do,
// each socket must get its share, no window may be taken back, nobody may wait for ever, and at the end all memory must be
// free. Records are only there with TIP_RECORD.
#include "peer.h"

enum { STREAM, RECORDS, DATAGRAMS, KINDS };
enum { LONGEST = 16384 + 5 + 8 + 16, HEADER = 5, LOST_MS = 300, UDP_PORT = 4000 };

typedef struct {  // number i is for tip.sockets[i]
    uint8_t kind;
    uint16_t port;
    // The server. What it sends is byte_at(seq), so it only needs the numbers
    bool silent;                     // sends nothing
    uint32_t deaf_until;             // acknowledges nothing
    uint32_t seq, acked, edge, mss;  // edge: the end of our window
    uint32_t moved_at, new_at;       // it went on; we took a new byte
    uint32_t heard, told;            // the end of what it has of ours, and has acknowledged
    // The program
    bool reads, writes;
    uint32_t read;                   // up to here
    uint32_t record;                 // bytes of the next one, 0 = not known
    bool asked, granted, proved;
    bool calm;                       // granted without trouble
    bool needs;                      // more than what is left of its share
    uint32_t turn, granted_at;
} side_t;

static side_t sides[TIP_SOCKETS];
static uint32_t progress[TIP_SOCKETS];  // bytes of a connection, otherwise records or datagrams that were read
static uint32_t steps_done, last_port, pings, pongs, loss;
static bool trouble;
static uint32_t count_granted, count_stalls, count_starves, count_datagrams;
static uint64_t count_bytes;

static uint32_t chance(uint32_t below) { return net_random() % below; }
static bool one_of(uint32_t n) { return !chance(n); }

static bool gets_memory(const side_t *d) { return d->granted && !d->proved && d->needs; }

// ---- The servers ---------------------------------------------------------------------------------

static void answer(side_t *d, uint32_t seq, uint32_t flags, uint32_t bytes) {
    send_segment((seg_t){.from_port = d->port, .to_port = d->port, .seq = seq, .ack = d->heard, .flags = flags,
                         .window = 65535, .bytes = bytes, .options = flags & S ? (const uint8_t *)"\2\4\5\xb4" : NULL});
    d->told = d->heard;
}

static void heard_segment(const got_t *g) {
    side_t *d = sides;
    while (d < sides + TIP_SOCKETS && (d->kind == DATAGRAMS || d->port != g->to_port))
        d++;
    if (d == sides + TIP_SOCKETS || g->flags & R)
        return;
    if (g->flags & S) {
        d->heard = g->seq + 1;
        return;
    }
    MUST(after(g->ack + g->window, d->edge) >= 0);  // the window is never taken back
    MUST(after(g->ack, d->acked) >= 0);
    d->edge = g->ack + g->window;
    if (g->ack != d->acked)
        d->moved_at = tip.now;
    d->acked = g->ack;
    for (uint32_t i = 0; i < g->bytes; i++)
        MUST(g->data[i] == byte_at(g->seq + i));
    if (after(g->seq, d->heard) <= 0 && after(g->seq + g->bytes, d->heard) > 0)
        d->heard = g->seq + g->bytes;
}

static void servers_hear(void) {
    static frame_t frames[64];
    uint32_t n = sents, tcp = segments();
    MUST(n <= 64);
    memcpy(frames, sent, n * sizeof *sent);
    for (uint32_t i = 0; i < tcp; i++) {
        got_t g = segment(i);
        heard_segment(&g);
    }
    forget_sent();
    for (uint32_t i = 0; i < n; i++) {
        const uint8_t *f = frames[i].data;
        if (f[12] == 8 && f[13] == 6)
            send_arp_answer(THEM, their_mac);
        pongs += f[12] == 8 && !f[13] && f[23] == IP_ICMP;
    }
}

static void server_sends(side_t *d) {
    const tip_socket_t *s = &tip.sockets[d - sides];
    if (d->acked != d->seq && after(tip.now, d->moved_at) > LOST_MS) {
        d->seq = d->acked;
        d->moved_at = tip.now;
    }
    int32_t fits = after(d->edge, d->seq);
    if (after(tip.now, d->deaf_until) < 0)
        return;
    if (d->silent || fits <= 0) {
        if (d->told != d->heard)
            answer(d, d->seq, A, 0);
        return;
    }
    if (d->seq == d->acked)
        d->moved_at = tip.now;
    uint32_t n = least(fits, one_of(4) ? 1 + chance(d->mss) : d->mss), seq = d->seq;
    d->seq += n;
    if (loss && one_of(loss))
        return;
    uint32_t before = s->rcv_nxt;
    bool next = seq == before, must = s->held < TIP_SHARE_PACKETS;
    answer(d, seq, A | P, n);
    if (s->rcv_nxt != before)
        d->new_at = tip.now;
    MUST(!next || !must || after(s->rcv_nxt, seq + n) >= 0);  // its share is always there
}

// ---- The programs --------------------------------------------------------------------------------

static void restart(side_t *d) {
    tip_socket_t *s = d - sides + tip.sockets;
    if (s->state != TIP_FREE)
        d->kind == DATAGRAMS ? tip_forget(s) : tip_abort(s);
    servers_hear();
    *d = (side_t){.kind = d->kind, .reads = true, .writes = true, .port = UDP_PORT + d - sides};
    if (d->kind == DATAGRAMS) {
        MUST(tip_reserve(s, 0, d->port, true, false));
        s->state = TIP_DATAGRAMS;
        return;
    }
    d->port = 10000 + last_port++ % 20000;
    d->mss = one_of(3) ? 64 + chance(600) : TIP_MSS;
    d->read = d->acked = d->edge = net_random();
    d->seq = d->acked;
    d->moved_at = d->deaf_until = tip.now;
    MUST(tip_reserve(s, 0, d->port, false, false));
    MUST(tip_connect(s, THEM, d->port));
    for (uint32_t ms = 0; !d->heard; ms++) {
        MUST(ms < 10);
        pass(1);
        servers_hear();
    }
    answer(d, d->acked - 1, S | A, 0);
    pass(1);
    servers_hear();
    MUST(s->state == TIP_OPEN);
}

static void read_bytes(side_t *d, tip_socket_t *s, uint32_t n) {
    uint32_t left = n;
    for (const tip_piece_t *p = s->rx; left; p = p->next) {
        MUST(p);
        for (uint32_t i = 0, k = least(left, p->bytes); i < k; i++, left--)
            MUST(tip_piece_data(p)[i] == byte_at(d->read++));
    }
    tip_read(s, n);
    count_bytes += n;
    if (d->kind == STREAM)
        progress[d - sides] += n;
}

static uint32_t some(uint32_t n) { return one_of(2) ? n : 1 + chance(n); }

#if TIP_RECORD
static uint32_t last_turn;

static uint32_t length(void) {
    switch (chance(4)) {
    case 0: return LONGEST;
    case 1: return HEADER + 17 + chance(40);
    case 2: return HEADER + 17 + chance(3000);
    default: return HEADER + 17 + chance(LONGEST - HEADER - 17);
    }
}

static void read_records(side_t *d, tip_socket_t *s) {
    uint32_t there = s->rcv_nxt - d->read;
    if (!d->proved) {
        if (!d->record)
            d->record = length();
        if (there >= HEADER && !d->granted) {
            if (!d->asked)
                d->turn = ++last_turn;
            d->asked = true;
            uint32_t free = s->held < TIP_SHARE_PACKETS ? TIP_SHARE_PACKETS - s->held : 0;
            d->needs = after(d->read + d->record, s->rcv_nxt + free * TIP_MSS) > 0;
            d->granted = tip_expect(s, d->record);
            d->granted_at = tip.now;
            d->calm = !trouble;
            count_granted += d->granted;
            for (const side_t *o = sides; gets_memory(d) && o < sides + TIP_SOCKETS; o++)  // first come, first served
                MUST(o == d || !o->asked || o->granted || !o->needs || after(o->turn, d->turn) > 0);
        }
        if (!d->granted || there < d->record)
            return;
        tip_proved(s);
        d->proved = true;
    }
    if (!d->reads)
        return;
    uint32_t n = some(d->record);
    read_bytes(d, s, n);
    d->record -= n;
    if (!d->record) {
        d->asked = d->granted = d->proved = false;
        progress[d - sides]++;
    }
}

static bool waits(const side_t *d) { return d->asked && !d->granted; }

// Somebody who waits must see one of these before long: memory, the end of who is too slow, or that nobody reads
static void look_at_waiting(void) {
    static uint32_t moved_at, granted;
    uint32_t waiting = 0;
    for (const side_t *d = sides; d < sides + TIP_SOCKETS; d++)
        waiting += waits(d);
    for (side_t *d = sides; d < sides + TIP_SOCKETS; d++) {
        tip_socket_t *s = d - sides + tip.sockets;
        if (tip_starves(s)) {
            MUST(waits(d));
            for (const side_t *o = sides; o < sides + TIP_SOCKETS; o++)
                MUST(!gets_memory(o));
            count_starves++;
            moved_at = tip.now;
        }
        if (tip_stalls(s)) {
            MUST(d->granted && !d->proved && waiting && (trouble || !d->calm));
            MUST(after(tip.now, d->new_at) >= 5000 || after(tip.now, d->granted_at) >= 20000);
            count_stalls++;
            moved_at = tip.now;
            restart(d);
        }
    }
    if (!waiting || granted != count_granted)
        moved_at = tip.now;
    granted = count_granted;
    MUST(after(tip.now, moved_at) < 25000);
}
#else
static void read_records(side_t *d, tip_socket_t *s) { (void)d, (void)s; }
static void look_at_waiting(void) {}
#endif

static void write_some(side_t *d, tip_socket_t *s) {
    uint32_t wanted = some(one_of(3) ? d->kind == DATAGRAMS ? TIP_DATAGRAM : 3000 : 40), room = wanted;
    bool share = !s->sending;
    uint8_t *to = tip_space(s, &room);
    MUST(to || !share);  // the share again
    if (!to)
        return;
    uint32_t n = least(room, wanted);
    for (uint32_t i = 0; i < n; i++)
        to[i] = byte_at(s->ready + i);
    tip_written(s, n);
    if (d->kind == DATAGRAMS) {
        if (tip_send_datagram(s, THEM, 9, n) == TIP_LATER)
            tip_sent_bytes(s, n);
        MUST(!s->sending);
    }
}

static void program(side_t *d) {
    tip_socket_t *s = d - sides + tip.sockets;
    MUST(s->state == (d->kind == DATAGRAMS ? TIP_DATAGRAMS : TIP_OPEN));
    if (d->writes)
        write_some(d, s);
    if (d->kind == RECORDS)
        read_records(d, s);
    else if (d->reads && s->rx && d->kind == STREAM)
        read_bytes(d, s, some(s->rcv_nxt - d->read));
    else if (d->reads && s->rx) {
        for (uint32_t i = 0; i < s->rx->bytes; i++)
            MUST(tip_piece_data(s->rx)[i] == (uint8_t)i);
        tip_read_datagram(s);
        progress[d - sides]++;
        count_datagrams++;
    }
    invariants();
}

// ---- All together --------------------------------------------------------------------------------

static void send_datagram(side_t *d) {
    const tip_socket_t *s = &tip.sockets[d - sides];
    uint8_t f[1600];
    bool must = !s->held;
    receive(f, datagram(f, NULL, THEM, US, 9, d->port, chance(one_of(2) ? 30 : TIP_DATAGRAM + 1)));
    MUST(!must || s->rx);
}

static void ping(void) {
    uint8_t f[1600] = {0};
    uint32_t n = 8 + chance(one_of(3) ? 1400 : 60);
    f[34] = 8;
    uint16_t sum = tip_sum_end(tip_sum(0, f + 34, n));
    memcpy(f + 36, &sum, 2);
    receive(f, make_ip(f, THEM, US, IP_ICMP, n));
    pings++;
}

static void step(void) {
    side_t *d = &sides[chance(TIP_SOCKETS)];
    switch (chance(8)) {
    case 0: case 1: case 2:
        for (uint32_t k = 1 + chance(6); k; k--)
            d->kind == DATAGRAMS ? send_datagram(d) : server_sends(d);
        break;
    case 3: case 4: case 5:
        program(d);
        break;
    default:
        pass(1 + chance(trouble ? 30 : 3));  // long enough for somebody to be too slow
    }
    servers_hear();
    look_at_waiting();
    invariants();
    void *radio[TIP_RADIO + 1];  // it can always receive
    for (uint32_t k = 0; k < TIP_RADIO; k++)
        MUST((radio[k] = tip_block_take()));
    for (uint32_t k = 0; k < TIP_RADIO; k++)
        tip_block_give(radio[k]);
    steps_done++;
}

static void cause_trouble(void) {
    side_t *d = &sides[chance(TIP_SOCKETS)];
    switch (chance(7)) {
    case 0: d->reads = !d->reads; break;
    case 1: d->silent = !d->silent; break;
    case 2: d->writes = !d->writes; break;
    case 3: loss = one_of(2) ? 0 : 10 + chance(200); break;
    case 4: restart(d); break;
    case 5: d->deaf_until = tip.now + chance(8000); break;
    default:
        for (uint32_t k = chance(40); k; k--, servers_hear())
            ping();
    }
}

// Nobody causes trouble any more, but some programs still do not read. All others must go on
static void calm(bool all_read) {
    uint32_t end = tip.now + 200000;
    loss = 0;
    trouble = false;
    for (uint32_t i = 0; i < TIP_SOCKETS; i++) {
        sides[i].silent = false;
        sides[i].deaf_until = tip.now;
        sides[i].reads |= all_read;
        progress[i] = 0;
    }
    for (bool done = false; !done;) {
        step();
        done = true;
        for (uint32_t i = 0; i < TIP_SOCKETS; i++) {
            const side_t *d = &sides[i];
            done &= !d->reads || (d->kind == RECORDS && !all_read) ||
                    progress[i] >= (d->kind == STREAM ? 20000 : 3);
        }
        MUST(after(tip.now, end) < 0);
    }
    trouble = true;
}

int main(int n, char **a) {
    trouble = true;
    uint32_t steps = n > 1 ? strtoul(a[1], NULL, 0) : 100000;
    random_state = (n > 2 ? strtoul(a[2], NULL, 0) : 1) * 2654435761u | 1;
    while (steps_done < steps) {
        begin_test();
        for (uint32_t i = 0; i < TIP_SOCKETS; i++) {
#if TIP_RECORD
            sides[i].kind = one_of(2) ? RECORDS : chance(KINDS);
#else
            sides[i].kind = one_of(3) ? DATAGRAMS : STREAM;
#endif
            restart(&sides[i]);
        }
        for (uint32_t round = 0; round < 4; round++) {
            for (uint32_t k = 0; k < 5000; k++) {
                if (one_of(100))
                    cause_trouble();
                step();
            }
            calm(false);
            calm(true);
        }
        for (tip_socket_t *s = tip.sockets; s < tip.sockets + TIP_SOCKETS; s++)
            tip_forget(s);
        invariants();
        MUST(!tip.held && !tip.out && tip.free == TIP_BLOCKS);
    }
    MUST(pings == pongs);
#if TIP_RECORD
    MUST(TIP_BLOCKS > 200 || (count_stalls && count_starves));  // else the test did not get that far. So many are enough for all
#endif
    free(frame);
    printf("%llu bytes, %u records, %u stalls, %u starves, %u datagrams, %u pings, no room %u times\n",
           (unsigned long long)count_bytes, count_granted, count_stalls, count_starves, count_datagrams, pings, tip.no_room);
}
