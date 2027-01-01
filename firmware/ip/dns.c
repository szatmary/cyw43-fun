// SPDX-License-Identifier: MIT
// Asks for the IPv4 address of a name, RFC 1035. Names with .local go to everybody as multicast DNS, RFC 6762, 5.1.
#include <string.h>
#include "tcpip.h"

enum { PORT = 53, MULTICAST_PORT = 5353, TYPE_A = 1, CLASS_IN = 1, HERE = 0x8000, UNKNOWN_NAME = 3 };
enum { TRIES = 6, FIRST_MS = 1000, NAME_BYTES = 128, LONGEST_S = 86400 };
#define GROUP swap32(0xe00000fb)  // 224.0.0.251

typedef struct __attribute__((packed)) {
    uint16_t id, flags, questions, answers, authorities, more;
} dns_t;

typedef struct {
    tip_name_t state;
    char name[NAME_BYTES];
    bool local, known;       // known: ip is still right until `until`
    bool sent;               // the question of this try
    uint8_t tries;
    uint16_t id, port;
    uint32_t at;             // the start of this try
    uint32_t ip, until;
} question_t;
static question_t questions[TIP_ASKERS];
static uint32_t servers[2];

static bool is_local(const char *name) {
    uint32_t n = strlen(name);
    n -= n && name[n - 1] == '.';
    return n >= 6 && !memcmp(name + n - 6, ".local", 6);
}

static uint32_t server(const question_t *q) {  // in turn
    return q->local ? GROUP : servers[servers[1] ? q->tries % 2 : 0];
}

void tip_dns_servers(const uint32_t ip[2]) {
    memcpy(servers, ip, sizeof servers);
    for (question_t *q = questions; q < questions + TIP_ASKERS; q++)
        q->known = false;  // another network may have other names
}

static void next_try(question_t *q) {
    q->tries++;
    q->sent = false;
    q->at = tip.now;
    if (q->tries == TRIES)
        q->state = q->local ? TIP_NAME_UNKNOWN : TIP_NAME_NO_ANSWER;  // without a server nobody says that there is none
}

void tip_dns_ask(uint32_t who, const char *name) {
    question_t *q = &questions[who];
    if (q->known && !strcmp(q->name, name) && after(tip.now, q->until) < 0) {
        q->state = TIP_NAME_FOUND;
        return;
    }
    strncpy(q->name, name, sizeof q->name - 1);
    q->local = is_local(name);
    q->known = q->sent = false;
    q->tries = 0;
    q->at = tip.now;
    q->id = net_random();
    do
        q->port = 49152 + net_random() % (16384 / TIP_ASKERS) * TIP_ASKERS + who;
    while (tip_port_used(q->port, true, false));
    q->state = server(q) ? TIP_NAME_WAITS : TIP_NAME_NO_ANSWER;
}

tip_name_t tip_dns_answer(uint32_t who, uint32_t *ip) {
    *ip = questions[who].ip;
    return questions[who].state;
}

// Each part of the name with its length before it. Gives the bytes
static uint32_t put_name(uint8_t *to, const char *name) {
    uint32_t n = 0, length = 0;
    for (;; name++) {
        if (*name && *name != '.') {
            to[n + ++length] = *name;
            continue;
        }
        to[n] = length;
        n += length + !!length;
        length = 0;
        if (!*name)
            break;
    }
    to[n] = 0;
    return n + 1;
}

static void ask(question_t *q) {
    uint32_t n = strlen(q->name), bytes = sizeof(dns_t) + n + 1 + (q->name[n - 1] != '.') + 4, to = server(q);
    tip_ends_t e = {.to_ip = to, .port = q->port, .to_port = q->local ? MULTICAST_PORT : PORT, .net = tip_net_for(to)};
    e.ip = tip.nets[e.net].ip;
    tip_sent_t why;
    dns_t *h = (dns_t *)tip_datagram_new(&e, bytes, &why);
    if (!h) {
        if (why == TIP_NO_HOST)
            next_try(q);
        return;
    }
    *h = (dns_t){.id = q->id, .flags = swap16(q->local ? 0 : 0x100), .questions = swap16(1)};
    uint8_t *p = (uint8_t *)(h + 1);
    p += put_name(p, q->name);
    const uint16_t type[2] = {swap16(TYPE_A), swap16(CLASS_IN | (q->local ? HERE : 0))};  // HERE: answer only us
    memcpy(p, type, 4);
    tip_datagram_go(&e, bytes, q->local ? 255 : 64);
    q->sent = true;
}

static void round_of(question_t *q) {
    if (q->state != TIP_NAME_WAITS)
        return;
    if (tip.now - q->at >= FIRST_MS * (1 + q->tries / 2))
        next_try(q);
    if (q->state == TIP_NAME_WAITS && !q->sent)
        ask(q);
}

void tip_dns_round(void) {
    for (question_t *q = questions; q < questions + TIP_ASKERS; q++)
        round_of(q);
}

// After a name in a packet. NULL = it does not end
static const uint8_t *skip_name(const uint8_t *p, const uint8_t *end) {
    while (p < end && *p && *p < 0xc0)
        p += *p + 1;
    if (p >= end)
        return NULL;
    return p + (*p ? 2 : 1);  // or it goes on at another place
}

static uint8_t lower(uint8_t c) {
    return c >= 'A' && c <= 'Z' ? c + 32 : c;
}

// The question comes back with the answer. Gives what is after it, or NULL if it is another one
static const uint8_t *our_question(const question_t *q, const uint8_t *p, const uint8_t *end) {
    uint8_t ours[NAME_BYTES + 2];
    uint32_t n = put_name(ours, q->name);
    if (end - p < (int32_t)n + 4)
        return NULL;
    for (uint32_t i = 0; i < n; i++)
        if (lower(ours[i]) != lower(p[i]))
            return NULL;
    return p + n + 4;
}

typedef struct __attribute__((packed)) {
    uint16_t type, class;
    uint32_t seconds;
    uint16_t bytes;
} record_t;

static bool find_address(question_t *q, const uint8_t *p, const uint8_t *end, uint32_t records) {
    while (records-- && (p = skip_name(p, end)) && end - p >= (int32_t)sizeof(record_t)) {
        const record_t *r = (const record_t *)p;
        p += sizeof *r;
        if (swap16(r->bytes) > end - p)
            return false;
        if (r->type == swap16(TYPE_A) && (r->class & ~swap16(HERE)) == swap16(CLASS_IN) && r->bytes == swap16(4)) {
            memcpy(&q->ip, p, 4);
            q->until = tip.now + least(swap32(r->seconds), LONGEST_S) * 1000;
            return true;
        }
        p += swap16(r->bytes);
    }
    return false;
}

bool tip_dns_in(const tip_ends_t *e, const uint8_t *data, uint32_t bytes) {
    const dns_t *h = (const dns_t *)data;
    question_t *q = questions;
    while (q < questions + TIP_ASKERS && (q->state != TIP_NAME_WAITS || e->port != q->port))
        q++;
    if (q == questions + TIP_ASKERS)
        return false;
    if (!q->sent || e->to_port != (q->local ? MULTICAST_PORT : PORT) || (!q->local && e->to_ip != server(q)) ||
        bytes < sizeof *h || h->id != q->id || !(h->flags & swap16(0x8000)) || h->questions != swap16(1))
        return true;
    const uint8_t *end = data + bytes, *p = our_question(q, data + sizeof *h, end);
    uint32_t error = swap16(h->flags) & 15;
    if (!p)
        return true;
    if (!error && find_address(q, p, end, swap16(h->answers))) {
        q->known = true;
        q->state = TIP_NAME_FOUND;
    } else if (!error || error == UNKNOWN_NAME)
        q->state = TIP_NAME_UNKNOWN;
    else
        next_try(q);  // this server has a problem
    return true;
}
