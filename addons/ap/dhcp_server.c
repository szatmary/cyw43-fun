// SPDX-License-Identifier: MIT
#include <string.h>
#include "dhcp_server.h"

enum { OP, HTYPE, HLEN, XID = 4, FLAGS = 10, CIADDR = 12, YIADDR = 16, GIADDR = 24, CHADDR = 28, COOKIE = 236, OPTIONS = 240 };
enum { DISCOVER = 1, OFFER, REQUEST, DECLINE, ACK, NAK, RELEASE, INFORM };
enum { O_PAD = 0, O_MASK = 1, O_ROUTER = 3, O_DNS = 6, O_ADDRESS = 50, O_TIME = 51, O_TYPE = 53, O_SERVER = 54, O_END = 255 };
static const uint8_t cookie[4] = {99, 130, 83, 99};

_Static_assert(CYW_NET_AP_LEASE_S >= 10, "CYW_NET_AP_LEASE_S has to be at least 10 s, or devices have no time to renew their address");
_Static_assert(CYW_NET_AP_LEASE_S <= 4000000, "CYW_NET_AP_LEASE_S can be at most 4000000 s, as the time runs in ms in 32 bits");

typedef struct {
    const uint8_t *data;
    uint8_t type;
    uint32_t wanted, server;  // 0 = not there
} message_t;

static uint32_t get32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3];
}

static void put32(uint8_t *p, uint32_t v) {
    p[0] = v >> 24;
    p[1] = v >> 16;
    p[2] = v >> 8;
    p[3] = v;
}

// ---- Leases -------------------------------------------------------------------------------------

// The first addresses of the network, without the one of the server
static uint32_t address_of(const dhcp_server_t *s, const lease_t *l) {
    uint32_t host = l - s->lease + 1, own = s->ip & ~s->mask;
    return (s->ip & s->mask) + host + (host >= own);
}

static void set(lease_t *l, lease_state_t state, uint32_t now, uint32_t ms) {
    l->state = state;
    l->since = now;
    l->ms = ms;
}

static lease_t *lease_of(const dhcp_server_t *s, const uint8_t mac[6]) {
    for (const lease_t *l = s->lease; l < s->lease + CYW_NET_AP_LEASES; l++)
        if (l->state != LEASE_FREE && l->state != LEASE_TAKEN && !memcmp(l->mac, mac, 6))
            return (lease_t *)l;
    return NULL;
}

// For a new device: the address it wants, else an unused one, else the one that is over for the longest time
static lease_t *choose(dhcp_server_t *s, uint32_t now, uint32_t wanted) {
    lease_t *best = NULL;
    for (lease_t *l = s->lease; l < s->lease + CYW_NET_AP_LEASES; l++) {
        if (l->state != LEASE_FREE && l->state != LEASE_OLD)
            continue;
        if (address_of(s, l) == wanted)
            return l;
        if (!best || (best->state == LEASE_OLD && (l->state == LEASE_FREE || now - l->since > now - best->since)))
            best = l;
    }
    return best;
}

bool dhcp_server_start(dhcp_server_t *s, uint32_t ip, uint32_t mask, bool gateway) {
    uint32_t last = ~mask, host = ip & last, first_byte = ip >> 24;
    if (last & (last + 1) || last > 0xffffff || last < CYW_NET_AP_LEASES + 2 || !host || host == last)
        return false;
    if (!first_byte || first_byte == 127 || first_byte >= 224)
        return false;
    *s = (dhcp_server_t){.ip = ip, .mask = mask, .gateway = gateway};
    return true;
}

uint32_t dhcp_server_find(const dhcp_server_t *s, const uint8_t mac[6]) {
    const lease_t *l = lease_of(s, mac);
    return l && l->state == LEASE_BOUND ? address_of(s, l) : 0;
}

// ---- Messages -----------------------------------------------------------------------------------

static bool parse(message_t *m, const uint8_t *data, uint32_t bytes) {
    *m = (message_t){.data = data};
    if (bytes < OPTIONS || data[OP] != 1 || data[HTYPE] != 1 || data[HLEN] != 6 || get32(data + GIADDR) ||
        memcmp(data + COOKIE, cookie, 4))
        return false;
    for (uint32_t i = OPTIONS; i < bytes && data[i] != O_END;) {
        if (data[i] == O_PAD) {
            i++;
            continue;
        }
        if (bytes - i < 2 || bytes - i - 2 < data[i + 1])
            return false;
        uint32_t option = data[i], n = data[i + 1];
        const uint8_t *value = data + i + 2;
        if (option == O_TYPE && n == 1)
            m->type = *value;
        else if (option == O_ADDRESS && n == 4)
            m->wanted = get32(value);
        else if (option == O_SERVER && n == 4)
            m->server = get32(value);
        i += 2 + n;
    }
    return m->type;
}

static uint8_t *add(uint8_t *p, uint8_t option, uint32_t value) {
    p[0] = option;
    p[1] = 4;
    put32(p + 2, value);
    return p + 6;
}

static void make_reply(const dhcp_server_t *s, dhcp_reply_t *r, uint8_t type, const uint8_t mac[6], uint32_t ip) {
    memset(r, 0, sizeof *r);
    uint8_t *d = r->data, *p = d + OPTIONS;
    memcpy(r->mac, mac, 6);
    d[OP] = 2;
    d[HTYPE] = 1;
    d[HLEN] = 6;
    put32(d + YIADDR, ip);
    memcpy(d + CHADDR, mac, 6);
    memcpy(d + COOKIE, cookie, 4);
    *p++ = O_TYPE;
    *p++ = 1;
    *p++ = type;
    p = add(p, O_SERVER, s->ip);
    if (type != NAK) {
        if (ip)
            p = add(p, O_TIME, CYW_NET_AP_LEASE_S);
        p = add(p, O_MASK, s->mask);
        if (s->gateway) {
            p = add(p, O_ROUTER, s->ip);
            p = add(p, O_DNS, s->ip);
        }
    }
    *p = O_END;
}

static void offer(const dhcp_server_t *s, const lease_t *l, dhcp_reply_t *r) {
    uint32_t ip = address_of(s, l);
    make_reply(s, r, OFFER, l->mac, ip);
    put32(r->data + XID, l->xid);
    r->data[FLAGS] = l->broadcast << 7;
    r->ip = l->broadcast ? ~0u : ip;
}

// ACK or NAK. ip 0 = an ACK without an address, for INFORM
static void answer(const dhcp_server_t *s, const message_t *m, uint8_t type, uint32_t ip, dhcp_reply_t *r) {
    uint32_t has = get32(m->data + CIADDR);
    bool broadcast = m->data[FLAGS] & 0x80;
    make_reply(s, r, type, m->data + CHADDR, ip);
    memcpy(r->data + XID, m->data + XID, 4);
    r->data[FLAGS] = broadcast << 7;
    if (type == ACK)
        put32(r->data + CIADDR, has);
    r->ip = type == NAK ? ~0u : has ? has : broadcast ? ~0u : ip;
}

static void probe(const dhcp_server_t *s, uint32_t now, lease_t *l) {
    set(l, LEASE_PROBED, now, DHCP_PROBE_MS);
    dhcp_server_probe(address_of(s, l));  // the offer comes from dhcp_server_round()
}

static bool on_discover(dhcp_server_t *s, uint32_t now, const message_t *m, dhcp_reply_t *r) {
    const uint8_t *mac = m->data + CHADDR;
    lease_t *l = lease_of(s, mac);
    if (!l)
        l = choose(s, now, m->wanted);
    if (!l)
        return false;  // all in use
    memcpy(l->mac, mac, 6);
    l->xid = get32(m->data + XID);
    l->broadcast = m->data[FLAGS] & 0x80;
    if (l->state == LEASE_FREE || l->state == LEASE_OLD)
        probe(s, now, l);
    if (l->state == LEASE_PROBED)
        return false;
    offer(s, l, r);
    return true;
}

static bool on_request(dhcp_server_t *s, uint32_t now, const message_t *m, dhcp_reply_t *r) {
    lease_t *l = lease_of(s, m->data + CHADDR);
    if (m->server && m->server != s->ip) {  // it takes the offer of another server
        if (l && l->state == LEASE_OFFERED)
            set(l, LEASE_OLD, now, 0);
        return false;
    }
    uint32_t has = get32(m->data + CIADDR), ip = has ? has : m->wanted;  // has = it renews
    bool good = l && l->state != LEASE_PROBED && ip == address_of(s, l);
    if (good)
        set(l, LEASE_BOUND, now, CYW_NET_AP_LEASE_S * 1000u);
    answer(s, m, good ? ACK : NAK, good ? ip : 0, r);
    return true;
}

bool dhcp_server_input(dhcp_server_t *s, uint32_t now, const uint8_t from[6], const uint8_t *data, uint32_t bytes,
                       dhcp_reply_t *reply) {
    message_t m;
    // Nobody can ask for others, so one device cannot use up all addresses
    if (!parse(&m, data, bytes) || memcmp(from, data + CHADDR, 6))
        return false;
    lease_t *l = lease_of(s, from);
    uint32_t has = get32(data + CIADDR);
    switch (m.type) {
    case DISCOVER: return on_discover(s, now, &m, reply);
    case REQUEST: return on_request(s, now, &m, reply);
    case DECLINE:  // it has found somebody with this address
        if (l && m.server == s->ip && m.wanted == address_of(s, l))
            set(l, LEASE_TAKEN, now, DHCP_TAKEN_MS);
        return false;
    case RELEASE:
        if (l && l->state == LEASE_BOUND && m.server == s->ip && has == address_of(s, l))
            set(l, LEASE_OLD, now, 0);
        return false;
    case INFORM:
        if ((has & s->mask) != (s->ip & s->mask) || has == s->ip || !(has & ~s->mask) || !(~has & ~s->mask))
            return false;
        answer(s, &m, ACK, 0, reply);
        return true;
    default: return false;
    }
}

bool dhcp_server_round(dhcp_server_t *s, uint32_t now, dhcp_reply_t *reply) {
    for (lease_t *l = s->lease; l < s->lease + CYW_NET_AP_LEASES; l++) {
        if (l->state == LEASE_FREE || l->state == LEASE_OLD)
            continue;
        if (l->state == LEASE_PROBED && dhcp_server_taken(address_of(s, l), l->mac)) {
            set(l, LEASE_TAKEN, now, DHCP_TAKEN_MS);
            lease_t *other = choose(s, now, 0);
            if (other) {
                memcpy(other->mac, l->mac, 6);
                other->xid = l->xid;
                other->broadcast = l->broadcast;
                probe(s, now, other);
            }
            continue;
        }
        if (now - l->since < l->ms)
            continue;
        if (l->state == LEASE_PROBED) {
            set(l, LEASE_OFFERED, now, DHCP_OFFER_MS);
            offer(s, l, reply);
            return true;
        }
        set(l, l->state == LEASE_TAKEN ? LEASE_FREE : LEASE_OLD, now, 0);
    }
    return false;
}
