// SPDX-License-Identifier: MIT
// Asks a server for the time of day: SNTP, RFC 4330. Good for a second, which is enough for certificates.
#include <string.h>
#include "tcpip.h"

enum { PORT = 123, VERSION = 4, CLIENT = 3, SERVER = 4, LONGEST_STRATUM = 15 };
enum { FIRST_MS = 2000, LONGEST_MS = 128000, AGAIN_MS = 3600000, TRIES_FOR_A_NAME = 3 };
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
    uint8_t tries;      // with this ip
    uint16_t port;
    uint32_t ip;
    uint32_t number[2];  // random, so that nobody who does not see the question can answer it
    uint32_t at, wait;   // the next question is `wait` after `at`
} clock;

void tip_time_ask(const char *server) {
    memset(&clock, 0, sizeof clock);
    clock.name = server;
    clock.at = tip.now;
    tip_dns_ask(1, server);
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
    clock.at = tip.now;
    clock.wait = clock.wait && clock.wait < AGAIN_MS ? least(clock.wait * 2, LONGEST_MS) : FIRST_MS;
    clock.tries++;
    if (!h)
        return;
    clock.number[0] = net_random();
    clock.number[1] = net_random();
    *h = (sntp_t){.mode = VERSION << 3 | CLIENT, .sent = {clock.number[0], clock.number[1]}};
    tip_datagram_go(&e, sizeof *h, 64);
    clock.sent = true;
}

void tip_time_round(void) {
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
    uint32_t sent;
    memcpy(&sent, h->sent, sizeof sent);
    clock.sent = false;
    clock.tries = 0;
    clock.at = tip.now;
    clock.wait = AGAIN_MS;
    tip_time_is(swap32(sent) - UNIX_START);
    return true;
}
