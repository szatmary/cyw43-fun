// DHCP, DNS and SNTP of firmware/ip with a hand-made server. The answers also come damaged and cut off.
#include "peer.h"

enum { SERVER = THEM, SECOND = 0x0300000a, GOT = 0x0700000a, CLOCK = 0x09030201 };

static uint8_t f[1600], message[1500];

static const uint8_t *last_sent(uint32_t *bytes) {  // the data of the last datagram
    MUST(sents);
    const frame_t *l = &sent[sents - 1];
    *bytes = l->bytes - 42;
    return l->data + 42;
}

static uint32_t datagrams(void) {  // without questions for MAC addresses
    uint32_t n = 0;
    for (uint32_t i = 0; i < sents; i++)
        n += !sent[i].data[13];
    return n;
}

static uint32_t sent_to(void) {
    uint32_t ip;
    memcpy(&ip, sent[sents - 1].data + 30, 4);
    return ip;
}

static uint16_t sent_from_port(void) {
    return sent[sents - 1].data[34] << 8 | sent[sents - 1].data[35];
}

// ---- DHCP ----------------------------------------------------------------------------------------

static uint32_t option(uint32_t what) {  // of the last message, the first bytes of it. ~0 = not there
    uint32_t n, v = 0;
    const uint8_t *d = last_sent(&n);
    for (const uint8_t *o = d + 240; o < d + n && *o != 255; o += 2 + o[1])
        if (*o == what) {
            memcpy(&v, o + 2, least(o[1], 4));
            return v;
        }
    return ~0u;
}

static uint32_t make_answer(uint32_t type, uint32_t seconds) {
    uint32_t n;
    const uint8_t *d = last_sent(&n);
    memset(message, 0, sizeof message);
    memcpy(message, d, 240);
    message[0] = 2;
    memcpy(message + 16, &(uint32_t){type == 6 ? 0 : GOT}, 4);
    uint8_t *o = message + 240;
    o += (memcpy(o, (uint8_t[]){53, 1, type, 0, 54, 4, 10, 0, 0, 2, 1, 4, 255, 255, 255, 0, 3, 4, 10, 0, 0, 2}, 22), 22);
    o += (memcpy(o, (uint8_t[]){6, 8, 10, 0, 0, 2, 10, 0, 0, 3, 42, 8, 1, 2, 3, 9, 10, 0, 0, 8}, 20), 20);
    o += (memcpy(o, (uint8_t[]){51, 4, 0, 0, seconds >> 8, seconds, 255}, 7), 7);
    return o - message;
}

static void answer(uint32_t type, uint32_t seconds) {
    uint32_t n = make_answer(type, seconds);
    receive(f, datagram(f, message, SERVER, tip.nets[0].ip ? tip.nets[0].ip : GOT, 67, 68, n));
}

static void begin_dhcp(void) {
    begin_test();
    tip_address(0, 0, 0, 0);
    leases = 0;
    forget_sent();
    tip_dhcp_start("pico");
    SAME(sents, 1);
    SAME(option(53), 1);
    SAME(sent_to(), 0xffffffff);
}

static void step(uint32_t ms) {
    for (uint32_t i = 0; i < ms; i += 10) {
        tip.now += 10;
        tip_round();
        tip_dhcp_round();
        tip_dns_round();
        tip_time_round();
        invariants();
    }
}

static void get_lease(uint32_t seconds) {
    begin_dhcp();
    answer(2, seconds);
    SAME(option(53), 3);
    SAME(option(50), GOT);
    SAME(option(54), SERVER);
    SAME(option(12), 'p' | 'i' << 8 | 'c' << 16 | 'o' << 24);
    SAME(leases, 0);
    answer(5, seconds);
    SAME(leases, 1);
    SAME(leased.ip, GOT);
    SAME(leased.mask, MASK);
    SAME(leased.gateway, SERVER);
    SAME(leased.dns[0], SERVER);
    SAME(leased.dns[1], SECOND);
    SAME(leased.time, CLOCK);  // the first of those that it names
}

static void dhcp(void) {
    begin_dhcp();  // nobody answers
    step(60000);
    SAME(sents >= 6 && sents <= 8, true);
    answer(5, 100);  // an ACK without a request
    SAME(leases, 0);

    get_lease(3600);
    answer(5, 3600);
    SAME(leases, 1);
    send_arp_answer(SERVER, their_mac);
    forget_sent();
    step(1790000);
    SAME(datagrams(), 0);
    step(20000);  // half of the time is over
    send_arp_answer(SERVER, their_mac);
    step(10);
    SAME(sent_to(), SERVER);
    SAME(option(53), 3);
    SAME(option(50), ~0u);
    answer(5, 3600);
    SAME(leases, 1);  // nothing new
    forget_sent();
    step(1700000);
    SAME(datagrams(), 0);
    quiet = true;  // the server is gone
    step(1500000);
    quiet = false;
    step(300000);
    SAME(sent_to(), 0xffffffff);
    SAME(leases, 1);
    step(200000);
    SAME(leases, 2);
    SAME(leased.ip, 0);
    SAME(option(53), 1);

    get_lease(3600);
    step(1810000);
    send_arp_answer(SERVER, their_mac);
    step(10);
    SAME(option(53), 3);
    answer(6, 0);  // another network now
    SAME(leased.ip, 0);
    SAME(option(53), 1);

    get_lease(60);  // so short that the time since the first request is below the shortest wait for an answer
    forget_sent();
    step(29000);
    SAME(datagrams(), 0);
    step(2000);  // half of the time is over, but the address of the server must be asked for first
    SAME(datagrams(), 0);
    send_arp_answer(SERVER, their_mac);
    step(10);
    SAME(datagrams(), 1);
    SAME(sent_to(), SERVER);
    SAME(option(53), 3);
    answer(5, 60);
    step(20000);
    SAME(leases, 1);  // it was never without its address

    begin_dhcp();
    answer(2, 100);
    answer(6, 0);
    SAME(option(53), 1);
    answer(2, 100);
    forget_sent();
    step(40000);  // the request stays without an answer: from the start
    SAME(option(53), 1);
    tip_dhcp_stop();
}

// ---- DNS -----------------------------------------------------------------------------------------

static void begin_dns(const char *name) {
    begin_test();
    send_arp_answer(SERVER, their_mac);
    tip_dns_servers((uint32_t[2]){SERVER, SECOND});
    tip_dns_ask(0, name);
    tip_dns_round();
    send_arp_answer(SERVER, their_mac);
    tip_dns_round();
}

static void add(uint32_t *n, const void *data, uint32_t bytes) {
    memcpy(message + *n, data, bytes);
    *n += bytes;
}

enum { ALIAS = 1, ADDRESS = 2, NOTHING = 4, FAILED_ = 8 };

static uint32_t make_dns(uint32_t what) {
    uint32_t n;
    const uint8_t *q = last_sent(&n);
    memcpy(message, q, n);
    message[2] = 0x81;
    message[3] = what & NOTHING ? 3 : what & FAILED_ ? 2 : 0;
    message[7] = !!(what & ALIAS) + !!(what & ADDRESS);
    if (what & ALIAS)
        add(&n, "\xc0\x0c\0\5\0\1\0\0\0\x3c\0\4\1x\xc0\x0c", 16);
    if (what & ADDRESS)
        add(&n, "\1x\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4\1\2\3\4", 18);
    return n;
}

static void dns_answer(uint32_t what, uint32_t from) {
    uint16_t port = sent_from_port();
    receive(f, datagram(f, message, from, US, sent_to() == 0xfb0000e0 ? 5353 : 53, port, make_dns(what)));
}

static tip_name_t name_is(uint32_t want) {
    uint32_t ip;
    tip_name_t s = tip_dns_answer(0, &ip);
    if (s == TIP_NAME_FOUND)
        SAME(ip, want);
    return s;
}

static void dns(void) {
    uint32_t n;
    begin_dns("www.example.com");
    SAME(memcmp(last_sent(&n) + 12, "\3www\7example\3com\0\0\1\0\1", 21), 0);
    SAME(n, 33);
    SAME(name_is(0), TIP_NAME_WAITS);
    dns_answer(ADDRESS, OUTSIDE);  // not the server
    SAME(name_is(0), TIP_NAME_WAITS);
    dns_answer(ALIAS | ADDRESS, SERVER);
    SAME(name_is(0x04030201), TIP_NAME_FOUND);
    forget_sent();
    tip_dns_ask(0, "www.example.com");  // still known
    SAME(name_is(0x04030201), TIP_NAME_FOUND);
    step(61000);
    tip_dns_ask(0, "www.example.com");
    SAME(name_is(0), TIP_NAME_WAITS);

    begin_dns("no.example.com.");
    SAME(memcmp(last_sent(&n) + 12, "\2no\7example\3com\0\0\1\0\1", 20), 0);
    SAME(n, 32);
    dns_answer(NOTHING, SERVER);
    SAME(name_is(0), TIP_NAME_UNKNOWN);
    begin_dns("a");
    dns_answer(ALIAS, SERVER);
    SAME(name_is(0), TIP_NAME_UNKNOWN);

    begin_dns("b.c");  // the first server has a problem, the second one knows it
    dns_answer(FAILED_, SERVER);
    step(10);
    send_arp_answer(SECOND, their_mac);
    step(10);
    SAME(sent_to(), SECOND);
    dns_answer(ADDRESS, SECOND);
    SAME(name_is(0x04030201), TIP_NAME_FOUND);

    begin_dns("b.c");
    step(14000);
    SAME(name_is(0), TIP_NAME_NO_ANSWER);

    begin_dns("printer.local");
    SAME(sent_to(), 0xfb0000e0);
    SAME(sent[sents - 1].data[22], 255);
    dns_answer(ADDRESS, 0x0900000a);
    SAME(name_is(0x04030201), TIP_NAME_FOUND);
    begin_dns("nobody.local");
    step(14000);
    SAME(name_is(0), TIP_NAME_UNKNOWN);

    begin_test();
    tip_dns_servers((uint32_t[2]){0, 0});
    tip_dns_ask(0, "b.c");
    SAME(name_is(0), TIP_NAME_NO_ANSWER);
}

// ---- Time ----------------------------------------------------------------------------------------

// The server got the question `took_ms` before its answer, which has this time
static uint32_t make_time(uint32_t seconds, uint32_t ms, uint32_t took_ms) {
    uint32_t n;
    const uint8_t *q = last_sent(&n);
    memset(message, 0, 48);
    message[0] = 0x24;
    message[1] = 2;
    memcpy(message + 24, q + 40, 8);
    for (int i = 0; i < 2; i++) {  // received, sent
        uint64_t at = (uint64_t)(uint32_t)(seconds + 2208988800u) * 1000 + ms - (i ? 0 : took_ms);
        uint32_t whole = swap32(at / 1000), part = swap32((at % 1000 << 32) / 1000 + 1);
        memcpy(message + 32 + 8 * i, &whole, 4);
        memcpy(message + 36 + 8 * i, &part, 4);
    }
    return 48;
}

static void time_answer_from(uint32_t server, uint32_t seconds, uint32_t ms, uint32_t took_ms) {
    receive(f, datagram(f, message, server, US, 123, sent_from_port(), make_time(seconds, ms, took_ms)));
}

static void time_answer(uint32_t seconds) {
    time_answer_from(0x04030201, seconds, 0, 0);
}

static void begin_time(void) {
    begin_dns("a.b");  // at the same time
    unix_time = 0;
    forget_sent();
    tip_time_ask("time.x", 0);
    step(10);
    dns_answer(ADDRESS, SERVER);
    step(10);
    send_arp_answer(GATEWAY, their_mac);
    step(10);
    SAME(sent_to(), 0x04030201);
}

static void time_of_day(void) {
    uint32_t n;
    begin_time();
    SAME(name_is(0), TIP_NAME_WAITS);
    last_sent(&n);
    SAME(n, 48);
    SAME(last_sent(&n)[0], 0x23);
    make_time(5, 0, 0);
    message[24] ^= 1;  // the answer to another question
    receive(f, datagram(f, message, 0x04030201, US, 123, sent_from_port(), 48));
    SAME(unix_time, 0);
    time_answer(1800000000);
    SAME(unix_time, 1800000000);
    unix_time = 0;
    time_answer(1800000001);  // only once
    SAME(unix_time, 0);
    step(20000);  // now nobody asks for a.b any more
    tip_dns_servers((uint32_t[2]){0, 0});
    forget_sent();
    step(3500000);
    SAME(datagrams(), 0);
    while (!datagrams()) {
        send_arp_answer(GATEWAY, their_mac);
        step(10);
    }
    time_answer(2300000000u);  // after the count of NTP has started again
    SAME(unix_time, 2300000000u);

    begin_time();  // no answer: fewer and fewer questions, and the name again
    forget_sent();
    tip_dns_servers((uint32_t[2]){0, 0});
    step(600000);
    SAME(datagrams() >= 3 && datagrams() <= 12, true);
    SAME(unix_time, 0);
}

// Parts of a second, and how long the answer was on its way
static void time_exact(void) {
    begin_time();
    step(70);  // the question is on its way for 30 ms, the server takes 20, and the answer 20
    time_answer_from(0x04030201, 1800000000, 990, 20);
    SAME(unix_time, 1800000001);  // the time of the answer and half of the way
    SAME(unix_ms, 15);
    SAME(time_way, 50);
    begin_time();
    step(100);
    make_time(1800000000, 500, 0);
    memset(message + 40, 0, 8);  // a server that does not know the time
    receive(f, datagram(f, message, 0x04030201, US, 123, sent_from_port(), 48));
    SAME(unix_time, 0);
    time_answer_from(0x04030201, 1800000000, 500, 400);  // its clock says that it took longer than we waited
    SAME(unix_time, 1800000000);
    SAME(unix_ms, 500);
    SAME(time_way, 0);
}

// The radio is kept awake for an answer, for half a second at most. An answer that was too long on its way counts as none:
// the question comes again 2 s after the first, then after 4 more, and after 8 more for the address that the name has then
static void time_too_slow(void) {
    begin_time();
    time_again = 0;
    step(400);
    MUST(time_waited);
    step(200);
    MUST(!time_waited);
    for (uint32_t wait = 2000; wait <= 4000; wait *= 2) {
        time_answer(1800000000);
        SAME(unix_time, 1800000000);
        step(wait - 700);
        MUST(!time_waited);
        step(200);
        MUST(time_waited);
        step(500);
    }
    time_answer(1800000000);
    MUST(!time_waited);
    step(7300);
    MUST(!time_waited);
    step(200);  // the name was asked for again, and is still known
    MUST(time_waited);
    time_again = 3600000;
    time_answer(1800000000);
    MUST(!time_waited);
}

// The platform says when the next question is due
static void time_again_when_told(void) {
    begin_time();
    time_again = 100000;
    time_answer(1800000000);
    step(20000);  // now nobody asks for a.b any more
    forget_sent();
    step(79000);
    SAME(datagrams(), 0);
    step(2000);
    SAME(datagrams(), 1);
    time_answer(1800000100);
    SAME(unix_time, 1800000100);
    time_again = 3600000;
}

// A server that is known by its address is asked first, and the one with the name when it does not answer
static void time_server_by_address(void) {
    begin_dns("a.b");
    dns_answer(ADDRESS, SERVER);
    unix_time = 0;
    forget_sent();
    tip_time_ask("time.x", CLOCK);
    step(10);
    send_arp_answer(GATEWAY, their_mac);
    step(10);
    SAME(sent_to(), CLOCK);
    SAME(sent_from_port() >= 49152, true);
    time_answer_from(0x04030201, 1800000000, 0, 0);  // not the one that was asked
    SAME(unix_time, 0);
    time_answer_from(CLOCK, 1800000000, 0, 0);
    SAME(unix_time, 1800000000);

    unix_time = 0;
    tip_time_ask("time.x", CLOCK);
    for (uint32_t i = 0; i < 20000 && sent_to() == CLOCK; i++) {
        step(10);
        send_arp_answer(GATEWAY, their_mac);
    }
    dns_answer(ADDRESS, SERVER);  // for time.x now
    for (uint32_t i = 0; i < 2000 && sent_to() != 0x04030201; i++) {
        step(10);
        send_arp_answer(GATEWAY, their_mac);
    }
    time_answer(1800000005);
    SAME(unix_time, 1800000005);
    tip_time_stop();
    forget_sent();
    step(7200000);
    SAME(datagrams(), 0);
}

// ---- Damaged answers -----------------------------------------------------------------------------

static void damaged(void) {
    for (uint32_t i = 0; i < 200000; i++) {
        bool names = i & 1;
        if (names)
            begin_dns("www.example.com");
        else
            begin_dhcp();
        uint32_t n = names ? make_dns(net_random() % 4) : make_answer(net_random() % 2 ? 2 : 5, 100);
        uint16_t port = names ? sent_from_port() : 68;
        for (uint32_t k = net_random() % 4; k; k--)
            message[(names ? 0 : 240) + net_random() % (n - (names ? 0 : 240))] = net_random();
        if (net_random() % 4 == 0)
            n = net_random() % (n + 1);
        uint8_t *copy = malloc(n ? n : 1);  // so that the sanitizer sees what is read after the end
        memcpy(copy, message, n);
        tip_ends_t e = {.ip = US, .to_ip = SERVER, .port = port, .to_port = names ? 53 : 67};
        tip_datagram(&e, &(tip_in_t){.data = copy, .bytes = n});
        free(copy);
        step(10);
    }
}

// ---- Pings of our own ----------------------------------------------------------------------------

enum { ECHO_BYTES = 8 + 32 };

// The answer to the last frame that we sent, which must be a ping for `to`. Then as told: from somebody else, with another
// token, or damaged
static void echo_answer(uint32_t to, uint32_t from, uint32_t token_change, uint32_t damage) {
    const frame_t *l = &sent[sents - 1];
    uint8_t a[34 + ECHO_BYTES];
    SAME(l->bytes, sizeof a);
    SAME(l->data[23], IP_ICMP);
    SAME(memcmp(l->data + 30, &to, 4), 0);
    SAME(l->data[34], 8);
    SAME(tip_sum_end(tip_sum(0, l->data + 34, ECHO_BYTES)), 0);
    memcpy(a, l->data, sizeof a);
    a[34] = 0;
    a[38] ^= token_change;
    memset(a + 36, 0, 2);
    uint16_t sum = tip_sum_end(tip_sum(0, a + 34, ECHO_BYTES)) ^ damage;
    memcpy(a + 36, &sum, 2);
    make_ip(a, from, US, IP_ICMP, ECHO_BYTES);
    receive(a, sizeof a);
}

static void echo(void) {
    begin_test();  // somebody in our network: first the question for its MAC address
    tip_echo_ask(THEM, 1000);
    rounds();
    SAME(sents, 1);
    SAME(sent[0].data[13], 6);
    pass(300);
    send_arp_answer(THEM, their_mac);
    SAME(sents, 1);
    rounds();
    SAME(sents, 2);
    SAME(memcmp(sent[1].data, their_mac, 6), 0);
    pass(2);
    extra_us = 345;
    echo_answer(THEM, OUTSIDE, 0, 0);
    echo_answer(THEM, THEM, 1, 0);
    echo_answer(THEM, THEM, 0, 1);
    SAME(tip.echo.state, TIP_ECHO_WAITS);
    echo_answer(THEM, THEM, 0, 0);
    SAME(tip.echo.state, TIP_ECHO_ANSWERED);
    SAME(tip.echo.us, 2345);  // without the time in which we asked for the address
    extra_us = 0;
    pass(2000);
    echo_answer(THEM, THEM, 0, 0);  // once more
    SAME(tip.echo.state, TIP_ECHO_ANSWERED);
    SAME(tip.echo.us, 2345);
    SAME(sents, 2);  // and we answer none of them

    forget_sent();  // nobody answers, and an answer that is late
    tip_echo_ask(THEM, 1000);
    pass(1000);
    SAME(sents, 1);
    SAME(tip.echo.state, TIP_ECHO_WAITS);
    pass(1);
    SAME(tip.echo.state, TIP_ECHO_NO_ANSWER);
    echo_answer(THEM, THEM, 0, 0);
    SAME(tip.echo.state, TIP_ECHO_NO_ANSWER);

    forget_sent();  // a new question ends the last one: its answer does not count for the new one
    tip_echo_ask(THEM, 1000);
    rounds();
    tip_echo_ask(THEM, 1000);
    echo_answer(THEM, THEM, 0, 0);
    SAME(tip.echo.state, TIP_ECHO_WAITS);
    rounds();
    SAME(sents, 2);
    echo_answer(THEM, THEM, 0, 0);
    SAME(tip.echo.state, TIP_ECHO_ANSWERED);

    forget_sent();  // no place for a frame: it goes out later, and the time counts from then
    no_frames = true;
    tip_echo_ask(THEM, 1000);
    pass(500);
    SAME(sents, 0);
    no_frames = false;
    pass(1);
    SAME(sents, 1);
    pass(7);
    echo_answer(THEM, THEM, 0, 0);
    SAME(tip.echo.state, TIP_ECHO_ANSWERED);
    SAME(tip.echo.us, 7000);

    begin_test();  // an address outside goes to the router
    tip_echo_ask(OUTSIDE, 1000);
    rounds();
    send_arp_answer(GATEWAY, their_mac);
    pass(3);
    echo_answer(OUTSIDE, OUTSIDE, 0, 0);
    SAME(tip.echo.state, TIP_ECHO_ANSWERED);

    begin_test();  // nobody has the address: we stop asking for it after some seconds
    tip_echo_ask(THEM, 20000);
    pass(3000);
    SAME(tip.echo.state, TIP_ECHO_WAITS);
    pass(3000);
    SAME(tip.echo.state, TIP_ECHO_NO_HOST);
    SAME(datagrams(), 0);
    begin_test();  // unless the limit is shorter
    tip_echo_ask(THEM, 1000);
    pass(1001);
    SAME(tip.echo.state, TIP_ECHO_NO_ANSWER);

    begin_test();  // we have no address
    tip_address(0, 0, 0, 0);
    forget_sent();
    tip_echo_ask(THEM, 1000);
    rounds();
    SAME(tip.echo.state, TIP_ECHO_NO_HOST);
    SAME(sents, 0);
}

int main(void) {
    dhcp();
    dns();
    echo();
    time_of_day();
    time_exact();
    time_too_slow();
    time_again_when_told();
    time_server_by_address();
    damaged();
    free(frame);
}
