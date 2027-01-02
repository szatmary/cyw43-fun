// Random and damaged packets, and random calls, for our TCP/IP: fuzz rounds [seed]. The sanitizers and invariants() watch
#include "peer.h"

static const uint32_t ips[] = {THEM, THEM, THEM, OUTSIDE, US, 0xffffffff, 0, 0xff00000a, 0xfb0000e0};

static uint32_t chance(uint32_t below) {
    return below ? net_random() % below : 0;
}

static bool one_of(uint32_t n) {
    return !chance(n);
}

static uint32_t near(uint32_t x) {
    switch (chance(8)) {
    case 0: return net_random();
    case 1: return x + chance(3000) - 1500;
    case 2: return x + chance(3) - 1;
    default: return x;
    }
}

// Mostly to one of our connections, with numbers that are right or nearly
static uint32_t segment_for(uint8_t *f) {
    const tip_socket_t *s = &tip.sockets[chance(TIP_SOCKETS)];
    static const uint8_t usual[] = {A, A, A, A | P, S, S | A, F | A, R, R | A};
    static const uint8_t options[][4] = {{2, 4, 5, 0xb4}, {2, 4, 0, 0}, {2, 0, 0, 0}, {1, 1, 1, 2}, {3, 200, 1, 1}, {1, 2, 4, 5}};
    bool known = s->ends.to_port && !one_of(6);
    seg_t g = {.from = known ? s->ends.to_ip : ips[chance(9)], .to = one_of(40) ? ips[chance(9)] : US,
               .from_port = known ? s->ends.to_port : 1 + chance(20), .to_port = s->ends.port && !one_of(20) ? s->ends.port : chance(100),
               .seq = near(one_of(2) ? s->rcv_nxt : s->rcv_nxt + chance(s->rcv_adv - s->rcv_nxt + 1)),
               .ack = near(one_of(3) ? s->una : one_of(2) ? s->nxt : s->max), .flags = one_of(8) ? chance(256) : usual[chance(9)],
               .window = one_of(4) ? 0 : one_of(2) ? chance(3000) : chance(65536),
               .bytes = one_of(2) ? 0 : one_of(2) ? chance(20) : chance(1457), .options = one_of(3) ? options[chance(6)] : NULL,
               .urgent = chance(65536)};
    if (!known)
        for (uint32_t i = 0; i < TIP_HALF_OPEN; i++)
            if (tip.half[i].ends.to_port && one_of(4)) {
                g.from = tip.half[i].ends.to_ip;
                g.from_port = tip.half[i].ends.to_port;
                g.seq = near(tip.half[i].irs + 1);
                g.ack = near(tip.half[i].iss + 1);
            }
    for (uint32_t i = 0; !known && i < TIP_WAITS; i++)
        if (tip.waits[i].ends.to_port && one_of(6)) {
            g.from = tip.waits[i].ends.to_ip;
            g.from_port = tip.waits[i].ends.to_port;
            g.to_port = tip.waits[i].ends.port;
            g.seq = near(tip.waits[i].rcv_nxt);
            g.ack = near(tip.waits[i].nxt);
        }
    return make_tcp(f, &g);
}

static uint32_t datagram_for(uint8_t *f) {
    uint32_t n = 8 + (one_of(2) ? chance(1473) : chance(30));
    for (uint32_t i = 0; i < n; i++)
        f[34 + i] = chance(256);
    tip_ends_t e = {.ip = US, .to_ip = THEM};
    const uint16_t head[4] = {swap16(chance(3)), swap16(60 + chance(10)), swap16(n), 0};
    memcpy(f + 34, head, 8);
    uint16_t sum = tip_sum_end(tip_sum(tip_sum_ends(&e, IP_UDP, n), f + 34, n));
    memcpy(f + 40, &sum, one_of(3) ? 0 : 2);
    return make_ip(f, THEM, US, IP_UDP, n);
}

static void packet(void) {
    uint8_t f[1600] = {0};
    uint32_t n, kind = chance(20);
    if (kind == 0) {
        n = 14 + chance(1500);
        for (uint32_t i = 0; i < n; i++)
            f[i] = chance(256);
        f[12] = 8;
        f[13] = one_of(3) ? 6 : 0;
    } else if (kind == 1) {
        send_arp_answer(ips[chance(9)] + (chance(20) << 24), their_mac);
        return;
    } else if (kind < 4)
        n = datagram_for(f);
    else
        n = segment_for(f);
    if (one_of(5)) {  // damaged, but the checksum of IP is right most of the time
        for (uint32_t i = 1 + chance(3); i; i--)
            f[14 + chance(one_of(2) ? 60 : n - 14)] = chance(256);
        memset(f + 24, 0, 2);
        uint32_t header = least(n - 14, (f[14] & 15) * 4);
        uint16_t sum = tip_sum_end(tip_sum(0, f + 14, header));
        memcpy(f + 24, &sum, 2);
    }
    if (one_of(30))
        n = chance(n + 1);
    receive(f, least(n, 1514));
}

static void call(void) {
    tip_socket_t *s = &tip.sockets[chance(TIP_SOCKETS)];
    bool stream = s->state >= TIP_CONNECTS && s->state <= TIP_OPEN;
    uint32_t n;
    switch (chance(13)) {
    case 0:
        if (s->state == TIP_FREE && tip_reserve(s, one_of(3) ? US : 0, one_of(2) ? 0 : 60 + chance(10), one_of(3), one_of(2)) &&
            s->state == TIP_RESERVED) {
            if (one_of(3))
                tip_listen(s);
            else if (!tip_connect(s, ips[chance(9)], 1 + chance(20)))
                tip_forget(s);
        }
        break;
    case 1:
        if (one_of(20))
            tip_close(s);
        break;
    case 2:
        if (one_of(20))
            tip_abort(s);
        break;
    case 3:
        if (stream && one_of(10))
            tip_end(s);
        break;
    case 4:
    case 5:
    case 6:
        n = 1 + chance(3000);
        if (stream && !s->end_wanted && tip_space(s, &n)) {
            n = 1 + chance(n);
            tip_written(s, n);
        } else if (s->state == TIP_DATAGRAMS && !s->sending && tip_space(s, &n)) {
            tip_written(s, n = chance(least(n, 1472) + 1));
            if (tip_send_datagram(s, ips[chance(9)], 1 + chance(20), n) == TIP_LATER)
                tip_sent_bytes(s, n);
            if (s->sending)
                tip_forget(s);
        }
        break;
    case 7:
        s->nodelay = one_of(2);
        s->more = one_of(2);
        s->keepalive = one_of(2);
        break;
    case 8:
        no_frames = one_of(4);
        break;
    case 9:
        if (one_of(200))
            tip_address(0, one_of(2) ? US : one_of(2) ? US + (1 << 24) : 0, MASK, GATEWAY);
        break;
    case 10:
        tip_line_up(s);
        break;
    default:
        if (s->state == TIP_DATAGRAMS && s->rx)
            tip_read_datagram(s);
        else if (s->rx) {
            n = 0;
            for (const tip_piece_t *p = s->rx; p; p = p->next)
                n += p->bytes;
            tip_read(s, 1 + chance(one_of(2) ? s->rx->bytes : n));
        }
    }
    invariants();
}

int main(int n, char **a) {
    uint32_t rounds_ = n > 1 ? strtoul(a[1], NULL, 0) : 100000;
    random_state = (n > 2 ? strtoul(a[2], NULL, 0) : 1) * 2654435761u | 1;
    uint32_t most_open = 0, accepted = 0;
    for (uint32_t i = 0; i < rounds_; i++) {
        if (i % 5000 == 0) {
            begin_test();
            quiet = true;
            isn = one_of(2) ? 0u - chance(20000) : net_random();
        }
        uint32_t what = chance(10), open = 0;
        if (what < 5)
            packet();
        else if (what < 8)
            call();
        else
            pass(one_of(50) ? chance(3000) : chance(5));
        for (uint32_t k = 0; k < TIP_SOCKETS; k++) {
            open += tip.sockets[k].state == TIP_OPEN;
            accepted += tip.sockets[k].state == TIP_OPEN && tip.sockets[k].rx;
        }
        most_open = most(open, most_open);
    }
    begin_test();
    free(frame);
    printf("at most %u connections, %u times data to read\n", most_open, accepted);
    return most_open < 3;
}
