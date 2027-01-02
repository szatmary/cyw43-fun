// SPDX-License-Identifier: MIT
// DHCP client for the network 0, RFC 2131. The first offer is taken.
#include <string.h>
#include "tcpip.h"

enum { CLIENT = 68, SERVER = 67, COOKIE = 0x63825363, OPTIONS = 60, BROADCAST = 0xffffffff };
enum { DISCOVER = 1, OFFER, REQUEST, DECLINE, ACK, NAK };
enum { O_MASK = 1, O_ROUTER = 3, O_DNS = 6, O_NAME = 12, O_ADDRESS = 50, O_TIME = 51, O_TYPE = 53, O_SERVER = 54,
       O_WANTED = 55, O_SIZE = 57, O_RENEW = 58, O_REBIND = 59, O_END = 255 };
enum { FIRST_MS = 1000, MOST_MS = 16000, LEAST_RENEW_MS = 60000, SHORT = 16, REQUESTS = 4, LONGEST_S = 2000000 };

typedef struct __attribute__((packed)) {
    uint8_t what, hardware, mac_bytes, hops;
    uint32_t id;
    uint16_t seconds, flags;
    uint32_t ours, yours, next, relay;
    uint8_t mac[16], names[192];
    uint32_t cookie;
} dhcp_t;

static struct {
    enum { OFF, ASKS, WANTS, HAS, RENEWS } state;  // RENEWS: still has it
    const char *name;
    uint8_t tries;
    uint32_t id, server;
    uint32_t at, wait;            // the last message, and how long an answer may take
    uint32_t since;               // the lease, with its times in ms
    uint32_t renew, rebind, end;
    tip_lease_t lease;
} dhcp;

static uint8_t *put(uint8_t *to, uint32_t option, const void *data, uint32_t bytes) {
    *to++ = option;
    *to++ = bytes;
    memcpy(to, data, bytes);
    return to + bytes;
}

// False: it could not be sent now, as there was no room or the address of the server has to be asked for
static bool ask(uint32_t type, uint32_t to) {
    static const uint8_t wanted[] = {O_MASK, O_ROUTER, O_DNS, O_TIME, O_RENEW, O_REBIND};
    bool has = dhcp.state >= HAS;
    tip_ends_t e = {.ip = has ? dhcp.lease.ip : 0, .to_ip = to, .port = CLIENT, .to_port = SERVER};
    tip_sent_t why;
    dhcp_t *h = (dhcp_t *)tip_datagram_new(&e, sizeof *h + OPTIONS, &why);
    if (!h)
        return false;
    memset(h, 0, sizeof *h + OPTIONS);
    *h = (dhcp_t){.what = 1, .hardware = 1, .mac_bytes = 6, .id = dhcp.id, .ours = e.ip, .cookie = swap32(COOKIE)};
    memcpy(h->mac, tip.nets[0].mac, 6);
    uint8_t *o = put((uint8_t *)(h + 1), O_TYPE, &(uint8_t){type}, 1);
    o = put(o, O_SIZE, &(uint16_t){swap16(1500)}, 2);
    o = put(o, O_WANTED, wanted, sizeof wanted);
    if (type == REQUEST && !has) {
        o = put(o, O_ADDRESS, &dhcp.lease.ip, 4);
        o = put(o, O_SERVER, &dhcp.server, 4);
    }
    o = put(o, O_NAME, dhcp.name, least(strlen(dhcp.name), OPTIONS - 31));
    *o = O_END;
    tip_datagram_go(&e, sizeof *h + OPTIONS, 64);
    dhcp.at = tip.now;
    dhcp.tries++;
    return true;
}

static void discover(void) {
    dhcp.state = ASKS;
    dhcp.id = net_random();
    dhcp.tries = 0;
    dhcp.wait = FIRST_MS;
    ask(DISCOVER, BROADCAST);
}

static void lost(void) {
    tip_leased(&(tip_lease_t){0});
    discover();
}

void tip_dhcp_start(const char *name) {
    dhcp.name = name;
    discover();
}

void tip_dhcp_stop(void) {
    dhcp.state = OFF;
}

void tip_dhcp_round(void) {
    uint32_t waited = tip.now - dhcp.at, age = tip.now - dhcp.since;
    if (dhcp.state == OFF)
        return;
    if (dhcp.state >= HAS) {
        if (age >= dhcp.end)
            lost();
        else if (age >= dhcp.renew && (dhcp.state == HAS || waited >= dhcp.wait)) {  // RFC 2131, 4.4.5
            bool anybody = age >= dhcp.rebind;
            if (dhcp.state == HAS)
                dhcp.id = net_random();
            if (ask(REQUEST, anybody ? BROADCAST : dhcp.server)) {  // else in the next round, not after the wait
                dhcp.state = RENEWS;
                // At least a minute, as the RFC wants it, but with a short lease there must be time for several tries
                dhcp.wait = most(((anybody ? dhcp.end : dhcp.rebind) - age) / 2, least(LEAST_RENEW_MS, dhcp.end / SHORT));
            }
        }
    } else if (!dhcp.tries || waited >= dhcp.wait) {
        if (dhcp.state == WANTS && dhcp.tries >= REQUESTS)
            discover();
        else if (ask(dhcp.state == WANTS ? REQUEST : DISCOVER, BROADCAST) && dhcp.tries > 1)
            dhcp.wait = least(2 * dhcp.wait, MOST_MS) + net_random() % 256;
    }
}

typedef struct {
    uint32_t type, server, time, renew, rebind;
    tip_lease_t lease;
} answer_t;

static uint32_t word(const uint8_t *from) {
    uint32_t v;
    memcpy(&v, from, 4);
    return v;
}

static void read_options(const uint8_t *o, const uint8_t *end, answer_t *a) {
    while (o < end && *o != O_END) {
        if (!*o) {
            o++;
            continue;
        }
        if (end - o < 2 || o[1] > end - o - 2)
            return;
        const uint8_t *v = o + 2;
        uint32_t what = o[0], bytes = o[1];
        o = v + bytes;
        if (what == O_TYPE && bytes == 1)
            a->type = *v;
        if (bytes < 4)
            continue;
        switch (what) {
        case O_MASK: a->lease.mask = word(v); break;
        case O_ROUTER: a->lease.gateway = word(v); break;
        case O_DNS:
            a->lease.dns[0] = word(v);
            a->lease.dns[1] = bytes >= 8 ? word(v + 4) : 0;
            break;
        case O_SERVER: a->server = word(v); break;
        case O_TIME: a->time = swap32(word(v)); break;
        case O_RENEW: a->renew = swap32(word(v)); break;
        case O_REBIND: a->rebind = swap32(word(v)); break;
        }
    }
}

static void granted(const answer_t *a) {
    uint32_t end = least(a->time, LONGEST_S), rebind = a->rebind, renew = a->renew;
    if (!rebind || rebind >= end)
        rebind = end * 7 / 8;
    if (!renew || renew >= rebind)
        renew = least(end / 2, rebind);
    dhcp.since = tip.now;
    dhcp.renew = renew * 1000;
    dhcp.rebind = rebind * 1000;
    dhcp.end = end * 1000;
    bool same = dhcp.state == RENEWS && !memcmp(&dhcp.lease, &a->lease, sizeof dhcp.lease);
    dhcp.lease = a->lease;
    dhcp.state = HAS;
    if (!same)
        tip_leased(&dhcp.lease);
}

bool tip_dhcp_in(const tip_ends_t *e, const uint8_t *data, uint32_t bytes) {
    const dhcp_t *h = (const dhcp_t *)data;
    if (e->port != CLIENT || e->net || dhcp.state == OFF)
        return false;
    if (e->to_port != SERVER || bytes < sizeof *h || h->what != 2 || h->id != dhcp.id || h->cookie != swap32(COOKIE) ||
        memcmp(h->mac, tip.nets[0].mac, 6))
        return true;
    answer_t a = {.lease.ip = h->yours};
    read_options(data + sizeof *h, data + bytes, &a);
    bool usable = a.lease.ip && a.lease.ip != BROADCAST && a.server;
    if (!a.lease.mask)
        a.lease.mask = swap32(0xffffff00);
    if (dhcp.state == ASKS && a.type == OFFER && usable) {
        dhcp.lease = a.lease;
        dhcp.server = a.server;
        dhcp.state = WANTS;
        dhcp.tries = 0;
        dhcp.wait = FIRST_MS;
        ask(REQUEST, BROADCAST);
    } else if (dhcp.state != WANTS && dhcp.state != RENEWS)
        return true;
    else if (a.type == ACK && usable && a.time)
        granted(&a);
    else if (a.type == NAK && dhcp.state == RENEWS)
        lost();
    else if (a.type == NAK)
        discover();
    return true;
}
