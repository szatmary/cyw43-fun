// SPDX-License-Identifier: MIT
// Ethernet, ARP, IPv4, ICMP echo both ways and UDP, see tcpip.h.
#include <string.h>
#include "tcpip.h"

enum { ETHERNET_BYTES = 14, IP_BYTES = 20, UDP_BYTES = 8, ICMP_BYTES = 8 };
enum { ECHO_ANSWER = 0, ECHO_ASK = 8, ECHO_DATA = 32 };
enum { TYPE_IP = 0x0800, TYPE_ARP = 0x0806 };
enum { NOT_FRAGMENTS = 0x4000, TTL = 64 };
enum { ARP_ASK = 1, ARP_ANSWER = 2 };
enum { ARP_MS = 1000, ARP_TRIES = 4, ARP_OLD_MS = 300000, FIRST_ANSWER_MS = 1000 };
enum { ANSWER_MS = 200 };  // so long an answer waits for a place in the radio's queue
enum { FIRST_PORT = 49152 };  // RFC 6335

typedef struct __attribute__((packed)) {
    uint16_t hardware, protocol;
    uint8_t mac_bytes, ip_bytes;
    uint16_t what;
    uint8_t from_mac[6];
    uint32_t from;
    uint8_t to_mac[6];
    uint32_t to;
} arp_t;
typedef struct __attribute__((packed)) {
    uint16_t from, to, bytes, sum;
} udp_t;
typedef struct __attribute__((packed)) {
    uint8_t type, code;
    uint16_t sum;
    uint32_t rest;
} icmp_t;

tip_t tip;
static uint8_t *out;  // the frame from tip_frame_new()

// ---- Checksums -----------------------------------------------------------------------------------

// The sum of 16-bit words in the order of the memory, RFC 1071. `sum` has 16 bits or a little more
uint32_t tip_sum(uint32_t sum, const void *data, uint32_t bytes) {
    const struct __attribute__((packed)) { uint32_t v; } *w = data;
    uint64_t s = sum;
    for (; bytes >= 16; bytes -= 16, w += 4)
        s += (uint64_t)w[0].v + w[1].v + w[2].v + w[3].v;
    for (; bytes >= 4; bytes -= 4)
        s += w++->v;
    uint32_t last = 0;
    memcpy(&last, w, bytes);
    s += last;
    s = (s & 0xffffffff) + (s >> 32);
    s = (s & 0xffff) + (s >> 16 & 0xffff) + (s >> 32);
    return s;
}

uint16_t tip_sum_end(uint32_t sum) {
    sum = (sum & 0xffff) + (sum >> 16);
    return ~(sum + (sum >> 16));
}

uint32_t tip_sum_ends(const tip_ends_t *e, uint32_t protocol, uint32_t bytes) {
    uint32_t x[3] = {e->ip, e->to_ip, swap16(protocol) | (uint32_t)swap16(bytes) << 16};
    return tip_sum(0, x, sizeof x);
}

// ---- Answers -------------------------------------------------------------------------------------

// The received frame has become its answer. True = it is kept until there is a place to send it
static bool answer(uint32_t net, const tip_in_t *in, uint32_t bytes) {
    if (!tip.answers_waiting && tip_frame_back(net, in->frame, bytes))
        return false;
    if (tip.answers_waiting == TIP_ANSWERS_WAIT || !tip_may_wait()) {
        tip.answers_lost++;
        return false;
    }
    tip.answers[tip.answers_waiting++] = (tip_answer_t){in->frame, in->packet, tip.now, bytes, net};
    return true;
}

static void rounds_answers(void) {
    uint32_t n = 0;
    for (; n < tip.answers_waiting; n++) {
        tip_answer_t *a = &tip.answers[n];
        if (after(tip.now, a->at) > ANSWER_MS)
            tip.answers_lost++;
        else if (!tip_frame_back(a->net, a->frame, a->bytes))
            break;
        tip_give_back(a->packet);
    }
    tip.answers_waiting -= n;
    memmove(tip.answers, tip.answers + n, tip.answers_waiting * sizeof *tip.answers);
}

// ---- ARP -----------------------------------------------------------------------------------------

static const uint8_t everybody[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

static void ask_everybody(uint32_t net, uint32_t ip) {
    if (!(out = tip_frame_new(ETHERNET_BYTES + sizeof(arp_t))))
        return;
    ethernet_t *h = (ethernet_t *)out;
    arp_t *a = (arp_t *)(h + 1);
    *a = (arp_t){swap16(1), swap16(TYPE_IP), 6, 4, swap16(ARP_ASK), .from = tip.nets[net].ip, .to = ip};
    memcpy(h->to, everybody, 6);
    memcpy(h->from, tip.nets[net].mac, 6);
    h->type = swap16(TYPE_ARP);
    memcpy(a->from_mac, tip.nets[net].mac, 6);
    tip_frame_send(net);
}

static tip_arp_t *find_arp(uint32_t net, uint32_t ip) {
    for (tip_arp_t *a = tip.arp; a < tip.arp + TIP_ARP; a++)
        if (a->ip == ip && a->net == net)
            return a;
    return NULL;
}

static tip_arp_t *new_arp(uint32_t net, uint32_t ip) {
    tip_arp_t *old = tip.arp;
    for (tip_arp_t *a = tip.arp; a < tip.arp + TIP_ARP; a++)  // free, or not used for the longest time
        if (old->ip && (!a->ip || after(old->used, a->used) > 0))
            old = a;
    *old = (tip_arp_t){.ip = ip, .net = net, .used = tip.now};
    return old;
}

static void ask(tip_arp_t *a) {
    a->at = tip.now;
    a->tries++;
    ask_everybody(a->net, a->ip);
}

static void rounds_arp(void) {
    for (tip_arp_t *a = tip.arp; a < tip.arp + TIP_ARP; a++) {
        if (!a->ip || after(tip.now, a->at) < (a->tries ? ARP_MS : ARP_OLD_MS))
            continue;
        if (a->tries > ARP_TRIES || (!a->tries && after(tip.now, a->used) > ARP_OLD_MS))
            a->ip = 0;
        else if (a->tries < ARP_TRIES)
            ask(a);
        else {  // nobody is there. tip_mac() says so for a while
            a->at = tip.now;
            a->tries++;
            a->known = false;
        }
    }
}

void tip_mac_learn(uint32_t net, uint32_t ip, const uint8_t *mac) {
    const tip_net_t *n = &tip.nets[net];
    if ((ip ^ n->ip) & n->mask || find_arp(net, ip))
        return;
    tip_arp_t *a = new_arp(net, ip);
    memcpy(a->mac, mac, 6);
    a->known = true;
    a->at = tip.now;
}

tip_sent_t tip_mac(uint32_t net, uint32_t ip, const uint8_t **mac) {
    const tip_net_t *n = &tip.nets[net];
    bool here = !((ip ^ n->ip) & n->mask);
    *mac = everybody;
    if (ip == 0xffffffff || (here && (ip | n->mask) == 0xffffffff))
        return TIP_SENT;
    if ((ip & 0xf0) == 0xe0) {  // a group
        static uint8_t group[6] = {1, 0, 0x5e};
        memcpy(group + 3, (uint8_t *)&ip + 1, 3);
        group[3] &= 0x7f;
        *mac = group;
        return TIP_SENT;
    }
    if (!here)
        ip = n->gateway;
    if (!ip || !n->ip)
        return TIP_NO_HOST;
    tip_arp_t *a = find_arp(net, ip);
    if (!a)
        ask(a = new_arp(net, ip));
    a->used = tip.now;
    *mac = a->mac;
    return a->known ? TIP_SENT : a->tries > ARP_TRIES ? TIP_NO_HOST : TIP_LATER;
}

// Only what we have asked for gets into the table. Two devices can have one address by mistake, and both answer: the
// first answer counts for a second, as in Linux
static bool arp_in(uint32_t net, const tip_in_t *in) {  // true = it is kept
    ethernet_t *ethernet = (ethernet_t *)in->frame;
    arp_t *h = (arp_t *)(ethernet + 1);
    if (h->hardware != swap16(1) || h->protocol != swap16(TYPE_IP) || h->mac_bytes != 6 || h->ip_bytes != 4)
        return false;
    uint32_t from = h->from;
    tip_arp_t *a = from ? find_arp(net, from) : NULL;
    if (a && !(h->from_mac[0] & 1) && (!a->known || a->tries || after(tip.now, a->at) > FIRST_ANSWER_MS)) {
        memcpy(a->mac, h->from_mac, 6);
        a->known = true;
        a->tries = 0;
        a->at = tip.now;
    }
    if (h->what != swap16(ARP_ASK) || h->to != tip.nets[net].ip || !h->to)
        return false;
    h->what = swap16(ARP_ANSWER);
    memcpy(h->to_mac, h->from_mac, 6);
    memcpy(h->from_mac, tip.nets[net].mac, 6);
    h->from = h->to;
    h->to = from;
    memcpy(ethernet->to, h->to_mac, 6);
    memcpy(ethernet->from, h->from_mac, 6);
    return answer(net, in, ETHERNET_BYTES + sizeof *h);
}

// ---- IP ------------------------------------------------------------------------------------------

uint32_t tip_net_for(uint32_t ip) {
    for (uint32_t i = 1; i < TIP_NETS; i++)
        if (tip.nets[i].ip && !((ip ^ tip.nets[i].ip) & tip.nets[i].mask))
            return i;
    return 0;
}

bool tip_ip_send(const tip_ends_t *e, const uint8_t *mac, uint32_t protocol, uint32_t bytes, uint32_t ttl) {
    ethernet_t *h = (ethernet_t *)out;
    ip_t *p = (ip_t *)(h + 1);
    if (mac)
        memcpy(h->to, mac, 6);
    memcpy(h->from, tip.nets[e->net].mac, 6);
    h->type = swap16(TYPE_IP);
    *p = (ip_t){0x45, .bytes = swap16(IP_BYTES + bytes), .id = swap16(++tip.ip_id), .ttl = ttl, .protocol = protocol,
                .from = e->ip, .to = e->to_ip};
    p->sum = tip_sum_end(tip_sum(0, p, IP_BYTES));
    return tip_frame_send(e->net);
}

uint8_t *tip_ip_new(uint32_t bytes) {
    out = tip_frame_new(ETHERNET_BYTES + IP_BYTES + bytes);
    return out ? out + ETHERNET_BYTES + IP_BYTES : NULL;
}

// ---- Pings ---------------------------------------------------------------------------------------

void tip_echo_ask(uint32_t ip, uint32_t limit_ms) {
    tip.echo = (tip_echo_t){.ip = ip, .token = net_random(), .until = tip.now + limit_ms, .state = TIP_ECHO_WAITS};
}

static void round_echo(void) {
    tip_echo_t *p = &tip.echo;
    if (p->state != TIP_ECHO_WAITS)
        return;
    if (after(tip.now, p->until) > 0) {
        p->state = TIP_ECHO_NO_ANSWER;
        return;
    }
    if (p->sent)
        return;
    tip_ends_t e = {.to_ip = p->ip, .net = tip_net_for(p->ip)};
    e.ip = tip.nets[e.net].ip;
    const uint8_t *mac;
    tip_sent_t why = tip_mac(e.net, p->ip, &mac);
    if (why == TIP_NO_HOST)
        p->state = TIP_ECHO_NO_HOST;
    icmp_t *h;
    if (why != TIP_SENT || !(h = (icmp_t *)tip_ip_new(ICMP_BYTES + ECHO_DATA)))
        return;
    *h = (icmp_t){ECHO_ASK, .rest = p->token};
    memset(h + 1, 0, ECHO_DATA);
    h->sum = tip_sum_end(tip_sum(0, h, ICMP_BYTES + ECHO_DATA));
    p->at = tip_us();
    p->sent = tip_ip_send(&e, mac, IP_ICMP, ICMP_BYTES + ECHO_DATA, TTL);
}

static void echo_answered(uint32_t from, uint32_t token) {
    tip_echo_t *p = &tip.echo;
    if (p->state != TIP_ECHO_WAITS || !p->sent || from != p->ip || token != p->token)
        return;
    p->us = tip_us() - p->at;
    p->state = TIP_ECHO_ANSWERED;
}

// The answer to a ping of somebody else goes back in the frame of the question
static bool icmp_in(const tip_ends_t *e, const tip_in_t *in, icmp_t *h, uint32_t bytes) {  // true = it is kept
    ethernet_t *ethernet = (ethernet_t *)in->frame;
    ip_t *p = (ip_t *)(ethernet + 1);
    uint32_t header = (uint8_t *)h - (uint8_t *)p;
    if (bytes < ICMP_BYTES || h->code || tip_sum_end(tip_sum(0, h, bytes)))
        return false;
    if (h->type == ECHO_ANSWER)
        echo_answered(e->to_ip, h->rest);
    if (h->type != ECHO_ASK)
        return false;
    memcpy(ethernet->to, ethernet->from, 6);
    memcpy(ethernet->from, tip.nets[e->net].mac, 6);
    p->from = e->ip;
    p->to = e->to_ip;
    p->ttl = TTL;
    p->sum = 0;
    p->sum = tip_sum_end(tip_sum(0, p, header));
    h->type = 0;
    h->sum = tip_sum_end((uint16_t)~h->sum + (uint16_t)~ECHO_ASK);  // RFC 1624
    return answer(e->net, in, ETHERNET_BYTES + header + bytes);
}

// ---- UDP -----------------------------------------------------------------------------------------

static bool udp_in(tip_ends_t *e, const uint8_t *data, uint32_t bytes, tip_in_t *in) {
    const udp_t *h = (const udp_t *)data;
    if (bytes < UDP_BYTES)
        return false;
    uint32_t n = swap16(h->bytes);
    if (n < UDP_BYTES || n > bytes || !h->from)
        return false;
    if (h->sum && tip_sum_end(tip_sum(tip_sum_ends(e, IP_UDP, n), data, n)))
        return false;
    e->port = swap16(h->to);
    e->to_port = swap16(h->from);
    in->data = (uint8_t *)data + UDP_BYTES;
    in->bytes = n - UDP_BYTES;
    if (tip_datagram(e, in))
        return false;
    tip_socket_t *s = NULL;
    for (tip_socket_t *k = tip.sockets; k < tip.sockets + TIP_SOCKETS; k++) {
        if (k->state != TIP_DATAGRAMS || k->ends.port != e->port || (k->ends.ip && k->ends.ip != e->ip))
            continue;
        if (!k->ends.to_port ? !s : k->ends.to_port == e->to_port && k->ends.to_ip == e->to_ip)
            s = k;  // one that is connected to them is better
    }
    if (!s)
        return false;
    tip_piece_t *p = tip_keep_small(s, in);
    if (!p && tip_may_promise(s))  // not what connections were promised
        p = tip_keep(s, in);
    if (!p) {
        tip.no_room++;
        return false;
    }
    p->ip = e->to_ip;
    p->port = e->to_port;
    tip_join(s, p);
    return in->kept;
}

uint8_t *tip_datagram_to(const uint8_t mac[6], uint32_t bytes) {
    uint8_t *h = tip_ip_new(UDP_BYTES + bytes);
    if (!h)
        return NULL;
    memcpy(out, mac, 6);
    return h + UDP_BYTES;
}

uint8_t *tip_datagram_new(const tip_ends_t *e, uint32_t bytes, tip_sent_t *why) {
    const uint8_t *mac;
    if ((*why = tip_mac(e->net, e->to_ip, &mac)) != TIP_SENT)
        return NULL;
    uint8_t *data = tip_datagram_to(mac, bytes);
    if (!data)
        *why = TIP_LATER;
    return data;
}

bool tip_datagram_go(const tip_ends_t *e, uint32_t bytes, uint32_t ttl) {
    udp_t *h = (udp_t *)(out + ETHERNET_BYTES + IP_BYTES);
    bytes += UDP_BYTES;
    *h = (udp_t){swap16(e->port), swap16(e->to_port), swap16(bytes)};
    uint16_t sum = tip_sum_end(tip_sum(tip_sum_ends(e, IP_UDP, bytes), h, bytes));
    h->sum = sum ? sum : 0xffff;  // 0 means there is none
    return tip_ip_send(e, NULL, IP_UDP, bytes, ttl);
}

tip_sent_t tip_send_datagram(tip_socket_t *s, uint32_t ip, uint16_t port, uint32_t bytes) {
    tip_ends_t e = {.to_ip = ip, .port = s->ends.port, .to_port = port, .net = tip_net_for(ip)};
    e.ip = s->ends.ip ? s->ends.ip : tip.nets[e.net].ip;
    tip_sent_t why;
    uint8_t *to = tip_datagram_new(&e, bytes, &why);
    if (to) {
        tip_copy_out(s, 0, to, bytes);
        tip_datagram_go(&e, bytes, TTL);
    }
    if (why != TIP_LATER)
        tip_sent_bytes(s, bytes);
    return why;
}

// ---- Received frames -----------------------------------------------------------------------------

static bool ip_in(uint32_t net, tip_in_t *in, uint32_t bytes) {
    ip_t *h = (ip_t *)(in->frame + ETHERNET_BYTES);
    const tip_net_t *n = &tip.nets[net];
    if (bytes < IP_BYTES)
        return false;
    uint32_t header = (h->version & 15) * 4, all = swap16(h->bytes), from = h->from, to = h->to;
    if (h->version >> 4 != 4 || header < IP_BYTES || all < header || all > bytes || tip_sum_end(tip_sum(0, h, header)))
        return false;
    if (h->fragment & ~swap16(NOT_FRAGMENTS))
        return false;
    bool ours = n->ip ? to == n->ip : h->protocol == IP_UDP;  // the DHCP server may already use our address
    bool many = to == 0xffffffff || (to & 0xf0) == 0xe0 || (n->ip && (to | n->mask) == 0xffffffff && !((to ^ n->ip) & n->mask));
    if ((!ours && !many) || (from & 0xff) >= 0xe0 || (from && from == n->ip) ||
        (n->ip && !((from ^ n->ip) & n->mask) && (from | n->mask) == 0xffffffff))
        return false;
    uint8_t *data = (uint8_t *)h + header;
    tip_ends_t e = {.ip = to, .to_ip = from, .net = net};
    in->room += bytes - all;
    bytes = all - header;
    if (h->protocol == IP_UDP)
        return udp_in(&e, data, bytes, in);
    if (!ours || in->frame[0] & 1 || !from)  // no answers to broadcasts
        return false;
    if (h->protocol == IP_ICMP)
        return icmp_in(&e, in, (icmp_t *)data, bytes);
    if (h->protocol != IP_TCP || bytes < sizeof(tcp_t))
        return false;
    const tcp_t *t = (const tcp_t *)data;
    header = (t->length >> 4) * 4;
    e.port = swap16(t->to);
    e.to_port = swap16(t->from);
    if (header < sizeof *t || header > bytes || !e.port || !e.to_port ||
        tip_sum_end(tip_sum(tip_sum_ends(&e, IP_TCP, bytes), data, bytes)))
        return false;
    in->data = (uint8_t *)data + header;
    in->bytes = bytes - header;
    return tcp_segment(&e, t, header, in);
}

bool tip_input(uint32_t net, uint8_t *frame, uint32_t bytes, uint32_t room, void *packet) {
    const ethernet_t *h = (const ethernet_t *)frame;
    if (bytes < ETHERNET_BYTES)
        return false;
    bytes -= ETHERNET_BYTES;
    tip_in_t in = {.frame = frame, .packet = packet, .room = room};
    if (h->type == swap16(TYPE_ARP) && bytes >= sizeof(arp_t))
        return arp_in(net, &in);
    if (h->type != swap16(TYPE_IP))
        return false;
    return ip_in(net, &in, bytes);
}

// ---- Sockets -------------------------------------------------------------------------------------

bool tip_port_used(uint16_t port, bool udp, bool reuse) {
    for (const tip_socket_t *s = tip.sockets; s < tip.sockets + TIP_SOCKETS; s++)
        if (s->state > TIP_FREE && s->state < TIP_OVER && s->ends.port == port && (s->state == TIP_DATAGRAMS) == udp &&
            !(reuse && (udp || s->state > TIP_LISTENS)))
            return true;
    for (const tip_wait_t *w = tip.waits; w < tip.waits + TIP_WAITS; w++)
        if (!udp && !reuse && w->ends.to_port && w->ends.port == port)
            return true;
    return false;
}

bool tip_reserve(tip_socket_t *s, uint32_t ip, uint16_t port, bool udp, bool reuse) {
    if (!port)
        do  // random, RFC 6056
            port = net_random() % (65536 - FIRST_PORT) + FIRST_PORT;
        while (tip_port_used(port, udp, false));
    else if (tip_port_used(port, udp, reuse))
        return false;
    s->state = udp ? TIP_DATAGRAMS : TIP_RESERVED;
    s->ends = (tip_ends_t){.ip = ip, .port = port};
    return true;
}

void tip_address(uint32_t net, uint32_t ip, uint32_t mask, uint32_t gateway) {
    tip_net_t *n = &tip.nets[net];
    n->ip = ip;
    n->mask = mask;
    n->gateway = gateway;
    for (tip_arp_t *a = tip.arp; a < tip.arp + TIP_ARP; a++)
        if (a->net == net)
            a->ip = 0;
    tcp_address(net, ip);
    if (ip)
        ask_everybody(net, ip);  // tells the others
}

void tip_round(void) {
    rounds_answers();
    rounds_arp();
    round_echo();
    tcp_rounds();
    for (tip_socket_t *s = tip.sockets; s < tip.sockets + TIP_SOCKETS; s++)
        if (s->state >= TIP_CONNECTS && s->state <= TIP_OPEN)
            tcp_round(s);
}
