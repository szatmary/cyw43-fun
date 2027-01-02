// SPDX-License-Identifier: MIT
// Asks a server for the time of day: SNTP, RFC 4330. The answer has the server's clock when it got the question and when it
// answered, and we know when we asked and when the answer came: the time on the way is known then, and half of it is the most
// that the result can be wrong, if the server is right.
#include <string.h>
#include "tcpip.h"

enum { PORT = 123, VERSION = 4, CLIENT = 3, SERVER = 4, LONGEST_STRATUM = 15 };
enum { FIRST_MS = 2000, LONGEST_MS = 128000, TRIES_FOR_A_NAME = 3 };
enum { LISTEN_MS = 500 };  // an answer that takes longer says too little about the time to stay awake for it
_Static_assert(TIP_ASKERS > 1, "it has questions of its own");
#define UNIX_START 2208988800u  // in seconds since 1900. Both counts start again in time

typedef struct __attribute__((packed)) {
    uint8_t mode, stratum, poll, precision;
    uint32_t delay, dispersion, reference;
    uint32_t set[2], question[2], received[2], sent[2];
} sntp_t;

static struct {
    const char *name;   // of the server. NULL = nobody has asked
    bool has_ip, sent;  // sent: an answer may come
    bool listens;       // tip_time_waits() was told so
    bool answered;      // the wait is the one until the next question, which begins with FIRST_MS again
    uint8_t tries;      // with this ip
    uint16_t port;
    uint32_t ip;
    uint32_t number[2];  // random, so that nobody who does not see the question can answer it
    uint32_t at, wait;   // the next question is `wait` after `at`
    uint32_t asked;      // when the last one went out
} clock;

static void awaits(bool on) {
    if (clock.listens != on)
        tip_time_waits(on);
    clock.listens = on;
}

void tip_time_ask(const char *server, uint32_t ip) {
    awaits(false);
    memset(&clock, 0, sizeof clock);
    clock.name = server;
    clock.at = tip.now;
    clock.ip = ip;
    clock.has_ip = ip;
    if (!ip)
        tip_dns_ask(1, server);
}

void tip_time_stop(void) {
    awaits(false);
    clock.name = NULL;
}

static void ask(void) {
    tip_ends_t e = {.to_ip = clock.ip, .to_port = PORT, .net = tip_net_for(clock.ip)};
    e.ip = tip.nets[e.net].ip;
    do
        clock.port = net_random() % 16384 + 49152;
    while (tip_port_used(clock.port, true, false));
    e.port = clock.port;
    tip_sent_t why;
    sntp_t *h = (sntp_t *)tip_datagram_new(&e, sizeof *h, &why);
    if (!h && why == TIP_LATER)
        return;
    clock.at = clock.asked = tip.now;
    clock.wait = clock.wait && !clock.answered ? least(clock.wait * 2, LONGEST_MS) : FIRST_MS;
    clock.answered = false;
    clock.tries++;
    if (!h)
        return;
    clock.number[0] = net_random();
    clock.number[1] = net_random();
    *h = (sntp_t){.mode = VERSION << 3 | CLIENT, .sent = {clock.number[0], clock.number[1]}};
    tip_datagram_go(&e, sizeof *h, 64);
    clock.sent = true;
    awaits(true);
}

typedef struct {
    uint32_t seconds, ms;  // since 1900. That count starts again in 2036, and differences stay right
} moment_t;

static moment_t moment(const void *time) {  // of the message, where nothing is aligned
    uint32_t seconds, fraction;
    memcpy(&seconds, time, sizeof seconds);
    memcpy(&fraction, (const uint8_t *)time + sizeof seconds, sizeof fraction);
    return (moment_t){swap32(seconds), (uint64_t)swap32(fraction) * 1000 >> 32};
}

void tip_time_round(void) {
    if (clock.listens && tip.now - clock.asked >= LISTEN_MS)
        awaits(false);
    if (!clock.name || tip.now - clock.at < clock.wait)
        return;
    if (!clock.has_ip) {
        tip_name_t state = tip_dns_answer(1, &clock.ip);
        if (state == TIP_NAME_WAITS)
            return;
        clock.has_ip = state == TIP_NAME_FOUND;
        if (!clock.has_ip) {  // perhaps the network has a problem
            clock.at = tip.now;
            clock.wait = LONGEST_MS;
            tip_dns_ask(1, clock.name);
            return;
        }
        clock.tries = 0;
    } else if (clock.tries == TRIES_FOR_A_NAME) {  // perhaps there is a better server with this name
        clock.has_ip = false;
        tip_dns_ask(1, clock.name);
        return;
    }
    ask();
}

bool tip_time_in(const tip_ends_t *e, const uint8_t *data, uint32_t bytes) {
    const sntp_t *h = (const sntp_t *)data;
    if (!clock.sent || e->port != clock.port)
        return false;
    if (e->to_port != PORT || e->to_ip != clock.ip || bytes < sizeof *h || (h->mode & 7) != SERVER || h->mode >> 6 == 3 ||
        !h->stratum || h->stratum > LONGEST_STRATUM || memcmp(h->question, clock.number, sizeof h->question))
        return true;
    moment_t got = moment(h->received), sent = moment(h->sent);
    if (!sent.seconds)
        return true;
    // On the way there and back, without the time that the server took. A server with a wrong clock can make that negative
    uint32_t away = tip.now - clock.asked, there = (sent.seconds - got.seconds) * 1000 + sent.ms - got.ms;
    uint32_t way = there < away ? away - there : 0, ms = sent.ms + way / 2;
    clock.sent = false;
    awaits(false);
    uint32_t wait = tip_time_is(sent.seconds - UNIX_START + ms / 1000, ms % 1000, way);
    if (!wait)  // too long on the way. The next question is due as after none, and the third asks for the name again:
        return true;  // a pool gives another server then
    clock.answered = true;
    clock.tries = 0;
    clock.at = tip.now;
    clock.wait = wait;
    return true;
}
