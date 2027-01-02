// SPDX-License-Identifier: MIT
#include "net_mdns.h"
#include "lwip/igmp.h"
#include "lwip/prot/dns.h"
#include "lwip/sys.h"
#include "lwip/timeouts.h"
#include "lwip/udp.h"

enum { PORT = 5353, HOP_LIMIT = 255, NSEC = 47, FLUSH = 0x8000, WANTS_UNICAST = 0x8000, TRUNCATED = 2, OPCODE = 0x78 };
enum { PROBES = 3, ANNOUNCEMENTS = 3, PROBE_MS = 250, SECOND_MS = 1000, TRUNCATED_MS = 450, LOST_MS = 1000 };
enum { TTL_HOST = 120, TTL_OTHER = 4500, TTL_LEGACY = 10 };  // seconds. RFC 6762 10, 6.7
enum { MANY_CONFLICTS = 15, CONFLICT_MS = 5000 };            // RFC 6762 8.1
enum { HOST = CYW_NET_MDNS_SERVICES, UNITS };  // the services come first. Each unit gets packets of its own
enum { NAME_BYTES = 100, PACKET_BYTES = 1100 };  // the longest name, and all records of a unit with such names

// Records of a unit. The host has only ADDRESS and NO_OTHER
enum {
    KIND = 1,       // the list of all types of services -> type
    INSTANCE = 2,   // type -> name of the service
    PLACE = 4,      // name of the service -> port and host
    TEXT = 8,
    ADDRESS = 16,
    NO_OTHER = 32,  // the host has nothing but its IPv4 address: who asks for IPv6 need not wait
    SERVICE = INSTANCE | PLACE | TEXT,
};

typedef struct {
    bool used;
    char label[MDNS_NAME_MAX + 1];  // in use; the next line has what was asked for
    mdns_service_t is;              // the host has only its name here
    uint32_t number;                // of the label, after a conflict
    uint32_t sent_at;
    uint8_t due;                    // records that somebody waits for
} unit_t;

static unit_t units[UNITS];
static struct netif *nif;
static struct udp_pcb *pcb;
static uint32_t my_ip;
static uint32_t round_;       // probes come first, then announcements
static uint32_t conflicts;
static uint32_t asker;        // whose question is due; 0 = of several
static const ip_addr_t group = IPADDR4_INIT_BYTES(224, 0, 0, 251);

// ---- Names --------------------------------------------------------------------------------------

static bool text_valid(const char *s, uint32_t size) {
    return *s && memchr(s, 0, size);
}

static void set_label(unit_t *u) {
    strcpy(u->label, u->is.name);
    u->number = 1;
}

// The next name after a conflict: name-2 for the host, "name (2)" for a service
static void next_label(unit_t *u) {
    bool host = u == &units[HOST];
    char more[16], *p = more + sizeof more;
    *--p = 0;
    if (!host)
        *--p = ')';
    for (uint32_t n = ++u->number; n; n /= 10)
        *--p = '0' + n % 10;
    *--p = host ? '-' : '(';
    if (!host)
        *--p = ' ';
    size_t room = MDNS_NAME_MAX - strlen(p), n = strlen(u->is.name);
    if (n > room)
        for (n = room; n && (u->is.name[n] & 0xc0) == 0x80;)  // not in the middle of a character
            n--;
    memcpy(u->label, u->is.name, n);
    strcpy(u->label + n, p);
}

static uint32_t add_label(uint8_t *to, const char *from, uint32_t n) {
    to[0] = n;
    memcpy(to + 1, from, n);
    return 1 + n;
}

// As in a packet: label (may be NULL), the parts of type (may be NULL), local. Returns the length
static uint32_t encode(uint8_t to[NAME_BYTES], const char *label, const char *type) {
    uint32_t n = label ? add_label(to, label, strlen(label)) : 0;
    while (type && *type) {
        const char *dot = strchr(type, '.');
        uint32_t part = dot ? dot - type : strlen(type);
        n += add_label(to + n, type, part);
        type = dot ? dot + 1 : NULL;
    }
    n += add_label(to + n, "local", 5);
    to[n] = 0;
    return n + 1;
}

// The name that owns a record, and the one in its data
static uint32_t owner_of(const unit_t *u, uint32_t record, uint8_t to[NAME_BYTES]) {
    return record == KIND                     ? encode(to, NULL, "_services._dns-sd._udp")
           : record == INSTANCE               ? encode(to, NULL, u->is.type)
           : record & (PLACE | TEXT)          ? encode(to, u->label, u->is.type)
                                              : encode(to, units[HOST].label, NULL);
}

static uint32_t target_of(const unit_t *u, uint32_t record, uint8_t to[NAME_BYTES]) {
    return record == KIND       ? encode(to, NULL, u->is.type)
           : record == INSTANCE ? encode(to, u->label, u->is.type)
                                : encode(to, units[HOST].label, NULL);
}

static uint32_t type_of(uint32_t record) {
    return record & (KIND | INSTANCE) ? DNS_RRTYPE_PTR
           : record == PLACE          ? DNS_RRTYPE_SRV
           : record == TEXT           ? DNS_RRTYPE_TXT
           : record == ADDRESS        ? DNS_RRTYPE_A
                                      : NSEC;
}

// ---- Sending ------------------------------------------------------------------------------------

typedef struct {
    struct pbuf *b;
    struct dns_hdr *head;
    uint32_t n;
} out_t;

static void put(out_t *o, const void *data, uint32_t bytes) {
    memcpy((uint8_t *)o->b->payload + o->n, data, bytes);
    o->n += bytes;
}

static void put16(out_t *o, uint32_t v) {
    uint16_t x = lwip_htons(v);
    put(o, &x, sizeof x);
}

static bool out_start(out_t *o) {
    o->b = pbuf_alloc(PBUF_TRANSPORT, PACKET_BYTES, PBUF_RAM);
    o->n = SIZEOF_DNS_HDR;
    if (!o->b)
        return false;  // lwIP's memory is full. Like a packet that got lost
    o->head = memset(o->b->payload, 0, SIZEOF_DNS_HDR);
    return true;
}

static void out_send(out_t *o, const ip_addr_t *to, uint32_t port) {
    pbuf_realloc(o->b, o->n);
    udp_sendto_if(pcb, o->b, to, port, nif);
    pbuf_free(o->b);
}

static uint32_t txt_of(const unit_t *u, const uint8_t **data) {
    static const uint8_t none[1];  // an empty record is one zero
    *data = u->is.txt.bytes ? u->is.txt.data : none;
    return LWIP_MAX(u->is.txt.bytes, 1);
}

static void put_record(out_t *o, const unit_t *u, uint32_t record, uint32_t longest, bool flush) {
    uint8_t name[NAME_BYTES];
    bool shared = record & (KIND | INSTANCE);
    uint32_t ttl = record & (KIND | INSTANCE | TEXT) ? TTL_OTHER : TTL_HOST;
    put(o, name, owner_of(u, record, name));
    put16(o, type_of(record));
    put16(o, DNS_RRCLASS_IN | (flush && !shared ? FLUSH : 0));
    put16(o, 0);
    put16(o, LWIP_MIN(ttl, longest));
    if (record == ADDRESS) {
        put16(o, sizeof my_ip);
        put(o, &my_ip, sizeof my_ip);
    } else if (record == TEXT) {
        const uint8_t *data;
        uint32_t n = txt_of(u, &data);
        put16(o, n);
        put(o, data, n);
    } else {
        uint32_t n = target_of(u, record, name);
        static const uint8_t only_address[3] = {0, 1, 0x80 >> DNS_RRTYPE_A};
        put16(o, n + (record == PLACE ? 6 : record == NO_OTHER ? sizeof only_address : 0));
        if (record == PLACE) {
            put16(o, 0);
            put16(o, 0);
            put16(o, u->is.port);
        }
        put(o, name, n);
        if (record == NO_OTHER)
            put(o, only_address, sizeof only_address);
    }
}

static uint32_t put_records(out_t *o, const unit_t *u, uint32_t records, uint32_t longest, bool flush) {
    uint32_t count = 0;
    for (uint32_t r = KIND; r <= NO_OTHER; r <<= 1)
        if (records & r) {
            put_record(o, u, r, longest, flush);
            count++;
        }
    return lwip_htons(count);
}

// The records that belong to others: who gets a name also wants its address
static uint32_t more_for(uint32_t records) {
    uint32_t more = records & INSTANCE ? PLACE | TEXT | ADDRESS : records & PLACE ? ADDRESS : 0;
    more |= records & ADDRESS ? NO_OTHER : records & NO_OTHER ? ADDRESS : 0;
    return more & ~records;
}

typedef struct {  // a question from a program that knows only plain DNS
    const uint8_t *name;
    uint32_t bytes, type, id;
} legacy_t;

static void send_answer(unit_t *u, uint32_t records, const ip_addr_t *to, uint32_t port, const legacy_t *legacy) {
    out_t o;
    if (!out_start(&o))
        return;
    uint32_t longest = legacy ? TTL_LEGACY : TTL_OTHER;
    o.head->flags1 = DNS_FLAG1_RESPONSE | DNS_FLAG1_AUTHORATIVE;
    if (legacy) {
        o.head->id = legacy->id;
        o.head->numquestions = PP_HTONS(1);
        put(&o, legacy->name, legacy->bytes);
        put16(&o, legacy->type);
        put16(&o, DNS_RRCLASS_IN);
    }
    o.head->numanswers = put_records(&o, u, records, longest, !legacy);
    o.head->numextrarr = put_records(&o, u, more_for(records), longest, !legacy);
    out_send(&o, to, port);
    if (to == &group) {
        u->sent_at = sys_now();
        u->due &= ~records;
    }
}

static void send_goodbye(const unit_t *u) {
    out_t o;
    if (!out_start(&o))
        return;
    o.head->flags1 = DNS_FLAG1_RESPONSE | DNS_FLAG1_AUTHORATIVE;
    o.head->numanswers = put_records(&o, u, u == &units[HOST] ? ADDRESS : SERVICE, 0, true);
    out_send(&o, &group, PORT);
}

static void send_probe(const unit_t *u) {
    out_t o;
    uint8_t name[NAME_BYTES];
    uint32_t record = u == &units[HOST] ? ADDRESS : PLACE;
    if (!out_start(&o))
        return;
    o.head->numquestions = PP_HTONS(1);
    put(&o, name, owner_of(u, record, name));
    put16(&o, DNS_RRTYPE_ANY);
    put16(&o, DNS_RRCLASS_IN | WANTS_UNICAST);
    o.head->numauthrr = put_records(&o, u, record, TTL_HOST, false);
    out_send(&o, &group, PORT);
}

// ---- Probing and announcing ---------------------------------------------------------------------

static void step(void *arg) {
    bool probes = round_ < PROBES;
    for (int i = 0; i < UNITS; i++) {
        if (!units[i].used)
            continue;
        if (probes)
            send_probe(&units[i]);
        else
            send_answer(&units[i], i == HOST ? ADDRESS : KIND | SERVICE, &group, PORT, NULL);
    }
    round_++;
    if (!probes)
        conflicts = 0;
    if (round_ < PROBES + ANNOUNCEMENTS)
        sys_timeout(probes ? PROBE_MS : SECOND_MS << (round_ - PROBES - 1), step, NULL);
}

static void answer_due(void *arg) {
    for (int i = 0; i < UNITS; i++)
        if (units[i].due)
            send_answer(&units[i], units[i].due, &group, PORT, NULL);
}

static void stop(void) {
    sys_untimeout(step, NULL);
    sys_untimeout(answer_due, NULL);
    for (int i = 0; i < UNITS; i++)
        units[i].due = 0;
    round_ = 0;
}

// Asks the network whether the names are free, then announces them
static void start(uint32_t delay_ms) {
    stop();
    if (my_ip && units[HOST].used)
        sys_timeout(conflicts >= MANY_CONFLICTS ? CONFLICT_MS : delay_ms, step, NULL);
}

static uint32_t some_ms(uint32_t most) {
    return LWIP_RAND() % most + 1;
}

// ---- Receiving ----------------------------------------------------------------------------------

typedef struct {
    const uint8_t *b;
    uint32_t n, at;
} in_t;

typedef struct {
    uint32_t name, type, class, ttl, data, bytes;  // name and data are places in the packet
} record_t;

static uint32_t get16(const in_t *p, uint32_t at) {
    return p->b[at] << 8 | p->b[at + 1];
}

static bool skip_name(in_t *p) {
    while (p->at < p->n) {
        uint32_t c = p->b[p->at];
        p->at += c >= 0xc0 ? 2 : 1 + c;
        if (!c || c >= 0xc0)
            return p->at <= p->n;
        if (c > MDNS_NAME_MAX)
            return false;
    }
    return false;
}

static bool next_question(in_t *p, record_t *r) {
    r->name = p->at;
    if (!skip_name(p) || p->at + 4 > p->n)
        return false;
    r->type = get16(p, p->at);
    r->class = get16(p, p->at + 2);
    p->at += 4;
    return true;
}

static bool next_record(in_t *p, record_t *r) {
    if (!next_question(p, r) || p->at + 6 > p->n)
        return false;
    r->ttl = get16(p, p->at) << 16 | get16(p, p->at + 2);
    r->bytes = get16(p, p->at + 4);
    r->data = p->at + 6;
    p->at = r->data + r->bytes;
    return p->at <= p->n;
}

static int lower(int c) {
    return c >= 'A' && c <= 'Z' ? c + 32 : c;
}

// Compares a name in the packet with an encoded one, as memcmp() does. Malformed names are different
static int name_order(const in_t *p, uint32_t at, const uint8_t *with) {
    uint32_t before = at;
    while (at < p->n) {
        uint32_t c = p->b[at];
        if (c >= 0xc0) {
            uint32_t to = at + 1 < p->n ? get16(p, at) & 0x3fff : before;
            if (to >= before)  // only backwards, so it ends
                return 1;
            before = at = to;
            continue;
        }
        if (c > MDNS_NAME_MAX || at + 1 + c > p->n)
            return 1;
        for (uint32_t i = 0; i <= c; i++) {
            int d = lower(p->b[at + i]) - lower(with[i]);
            if (d)
                return d;
        }
        if (!c)
            return 0;
        at += 1 + c;
        with += 1 + c;
    }
    return 1;
}

static bool owns(const in_t *p, const unit_t *u, uint32_t record, const record_t *r) {
    uint8_t name[NAME_BYTES];
    owner_of(u, record, name);
    return !name_order(p, r->name, name);
}

// Compares the data of a record of the same type with ours
static int data_order(const in_t *p, const unit_t *u, uint32_t record, const record_t *r) {
    uint8_t name[NAME_BYTES];
    const uint8_t *ours = (const uint8_t *)&my_ip;
    uint32_t n = sizeof my_ip, skip = 0;
    if (record & (KIND | INSTANCE | PLACE)) {
        uint8_t place[6] = {0, 0, 0, 0, u->is.port >> 8, u->is.port};
        skip = record == PLACE ? sizeof place : 0;
        int d = r->bytes < skip ? -1 : memcmp(p->b + r->data, place, skip);
        target_of(u, record, name);
        return d ? d : name_order(p, r->data + skip, name);
    }
    if (record == TEXT)
        n = txt_of(u, &ours);
    int d = memcmp(p->b + r->data, ours, LWIP_MIN(n, r->bytes));
    return d ? d : (int)r->bytes - (int)n;
}

// Something in the network has a name of ours. In the first rounds we only wanted it: take another one. Later
// ask again, and the other side can say whether it still has the name
static void conflict(unit_t *u) {
    bool taken = round_ <= PROBES;
    conflicts++;
    if (taken)
        next_label(u);
    start(taken ? PROBE_MS : some_ms(PROBE_MS));
}

static void on_response(in_t *p, uint32_t questions, uint32_t records) {
    record_t r;
    if (!round_)  // not asked yet
        return;
    while (questions--)
        if (!next_question(p, &r))
            return;
    while (records-- && next_record(p, &r)) {
        if ((r.class & ~FLUSH) != DNS_RRCLASS_IN || !r.ttl || r.type == NSEC)
            continue;
        for (int i = 0; i < UNITS; i++) {
            unit_t *u = &units[i];
            uint32_t record = i == HOST ? ADDRESS : r.type == DNS_RRTYPE_TXT ? TEXT : PLACE;
            if (u->used && owns(p, u, record, &r) && (r.type != type_of(record) || data_order(p, u, record, &r))) {
                conflict(u);
                return;
            }
        }
    }
}

// What a question wants from a unit
static uint32_t wanted(const in_t *p, int i, const record_t *q) {
    const unit_t *u = &units[i];
    uint32_t all = i == HOST ? ADDRESS : KIND | SERVICE, found = 0;
    if (!u->used || ((q->class & ~WANTS_UNICAST) != DNS_RRCLASS_IN && (q->class & ~WANTS_UNICAST) != DNS_RRCLASS_ANY))
        return 0;
    for (uint32_t r = KIND; r <= ADDRESS; r <<= 1)
        if (all & r && (q->type == type_of(r) || q->type == DNS_RRTYPE_ANY) && owns(p, u, r, q))
            found |= r;
    if (i == HOST && q->type == DNS_RRTYPE_AAAA && owns(p, u, NO_OTHER, q))
        found |= NO_OTHER;
    return found;
}

// Somebody else asks for the same name at the same time: who has the larger data gets it
static bool lost_race(const in_t *p, const record_t *r) {
    for (int i = 0; i < UNITS; i++) {
        uint32_t record = i == HOST ? ADDRESS : PLACE;
        if (units[i].used && r->type == type_of(record) && owns(p, &units[i], record, r) &&
            data_order(p, &units[i], record, r) > 0)
            return true;
    }
    return false;
}

static void on_question(in_t *p, const struct dns_hdr *head, const ip_addr_t *from, uint32_t port) {
    uint32_t want[UNITS] = {0}, questions = lwip_ntohs(head->numquestions), any = 0;
    uint32_t known = lwip_ntohs(head->numanswers), claims = lwip_ntohs(head->numauthrr);
    bool unicast = questions, slow = false, legacy = port != PORT;
    bool first = round_ <= PROBES;  // the names are not ours yet
    record_t r;
    legacy_t asked = {.id = head->id};
    for (uint32_t k = 0; k < questions; k++) {
        uint32_t start_of = p->at;
        if (!next_question(p, &r))
            return;
        for (int i = 0; i < UNITS; i++) {
            want[i] |= wanted(p, i, &r);
            slow |= want[i] & (KIND | INSTANCE);  // others may answer too
        }
        unicast &= r.class >> 15;
        if (legacy) {  // such a program asks one question. Its name cannot be compressed
            asked = (legacy_t){p->b + start_of, p->at - 4 - start_of, r.type, head->id};
            break;
        }
    }
    if (legacy) {
        for (int i = 0; i < UNITS && !first && asked.bytes <= NAME_BYTES; i++)
            if (want[i])
                send_answer(&units[i], want[i], from, port, &asked);
        return;
    }
    bool same_asker = asker == from->addr;
    while (known-- && next_record(p, &r))
        for (int i = 0; i < UNITS; i++)
            for (uint32_t k = KIND; k <= ADDRESS; k <<= 1) {
                uint32_t ttl = k & (KIND | INSTANCE | TEXT) ? TTL_OTHER : TTL_HOST;
                if (!((want[i] | units[i].due) & k) || r.type != type_of(k) || r.ttl < ttl / 2)
                    continue;
                if (owns(p, &units[i], k, &r) && !data_order(p, &units[i], k, &r)) {
                    want[i] &= ~k;
                    if (same_asker)
                        units[i].due &= ~k;
                }
            }
    bool probe = claims;
    while (round_ && first && claims-- && next_record(p, &r))
        if (lost_race(p, &r)) {
            start(LOST_MS);
            return;
        }
    if (first)
        return;
    uint32_t now = sys_now(), delay = slow ? 20 + some_ms(100) : 0;
    bool was_due = false;
    for (int i = 0; i < UNITS; i++) {
        any |= want[i];
        was_due |= units[i].due;
        if (want[i] && !probe && now - units[i].sent_at < SECOND_MS)
            delay = LWIP_MAX(delay, SECOND_MS - (now - units[i].sent_at));
    }
    if (!any)
        return;
    if (head->flags1 & TRUNCATED)  // more that it knows is on its way
        delay = LWIP_MAX(delay, TRUNCATED_MS);
    for (int i = 0; i < UNITS; i++) {
        if (!want[i])
            continue;
        bool recent = now - units[i].sent_at < TTL_HOST * 1000 / 4;
        if (unicast && recent)
            send_answer(&units[i], want[i], from, PORT, NULL);
        else if (!delay)
            send_answer(&units[i], want[i], &group, PORT, NULL);
        else
            units[i].due |= want[i];
    }
    if (delay && !was_due) {
        asker = from->addr;
        sys_untimeout(answer_due, NULL);  // it may still run for an answer that its asker knew already
        sys_timeout(delay, answer_due, NULL);
    } else if (was_due && !same_asker)
        asker = 0;
}

static void on_packet(void *arg, struct udp_pcb *u, struct pbuf *b, const ip_addr_t *from, u16_t port) {
    struct dns_hdr head;
    in_t p = {b->payload, b->len, SIZEOF_DNS_HDR};
    bool whole = !b->next && b->len >= SIZEOF_DNS_HDR;  // a frame never needs two buffers
    bool near = ip4_addr_netcmp(from, netif_ip4_addr(nif), netif_ip4_netmask(nif)) && from->addr != my_ip;
    if (whole && near && my_ip && units[HOST].used) {
        memcpy(&head, b->payload, sizeof head);
        uint32_t records = lwip_ntohs(head.numanswers) + lwip_ntohs(head.numauthrr) + lwip_ntohs(head.numextrarr);
        bool plain = !(head.flags1 & OPCODE) && !(head.flags2 & DNS_FLAG2_ERR_MASK);
        if (plain && !(head.flags1 & DNS_FLAG1_RESPONSE))
            on_question(&p, &head, from, port);
        else if (plain && port == PORT)
            on_response(&p, lwip_ntohs(head.numquestions), records);
    }
    pbuf_free(b);
}

// ---- Host ---------------------------------------------------------------------------------------

void net_mdns_begin(struct netif *netif) {
    nif = netif;
    pcb = udp_new();
    err_t e = udp_bind(pcb, IP4_ADDR_ANY, PORT);  // right after lwip_init(), so there is one, and the port is free
    LWIP_ASSERT("port for multicast DNS", e == ERR_OK);
    pcb->ttl = HOP_LIMIT;
    udp_bind_netif(pcb, netif);
    udp_recv(pcb, on_packet, NULL);
    e = igmp_joingroup_netif(netif, &group);
    LWIP_ASSERT("group for multicast DNS", e == ERR_OK);
}

void net_mdns_address(uint32_t ip) {
    if (ip == my_ip)
        return;
    my_ip = ip;
    start(some_ms(PROBE_MS));
}

bool net_mdns_ready(void) {
    return round_ > PROBES;
}

void net_mdns_goodbye(void) {
    for (int i = 0; i < UNITS; i++)
        if (units[i].used && net_mdns_ready())
            send_goodbye(&units[i]);
}

int net_mdns_host(const char *name) {
    unit_t *u = &units[HOST];
    if (!text_valid(name, sizeof u->label) || strchr(name, '.'))
        return MDNS_E_ARGUMENT;
    if (u->used && !strcmp(name, u->is.name))
        return 0;
    net_mdns_goodbye();
    strcpy(u->is.name, name);
    set_label(u);
    u->used = true;
    start(some_ms(PROBE_MS));
    return 0;
}

const char *net_mdns_name(void) {
    return units[HOST].label;
}

// ---- Services -----------------------------------------------------------------------------------

static bool txt_valid(const mdns_txt_t *t) {
    uint32_t at = 0;
    while (t->bytes <= MDNS_TXT_MAX && at < t->bytes)
        at += 1 + t->data[at];
    return at == t->bytes;
}

static bool type_valid(const char *type) {  // "_name._tcp" or "_name._udp"
    const char *dot = strchr(type, '.');
    return *type == '_' && dot > type + 1 && (!strcmp(dot, "._tcp") || !strcmp(dot, "._udp"));
}

int net_mdns_add(const mdns_service_t *s) {
    if (!units[HOST].used)
        return MDNS_E_NO_HOST;
    if (!text_valid(s->name, sizeof s->name) || !text_valid(s->type, sizeof s->type) || !type_valid(s->type) ||
        !s->port || !txt_valid(&s->txt))
        return MDNS_E_ARGUMENT;
    int slot = 0;
    while (slot < CYW_NET_MDNS_SERVICES && units[slot].used)
        slot++;
    if (slot == CYW_NET_MDNS_SERVICES)
        return MDNS_E_FULL;
    units[slot] = (unit_t){.used = true, .is = *s};
    set_label(&units[slot]);
    start(some_ms(PROBE_MS));
    return slot;
}

static bool slot_valid(int slot) {
    return slot >= 0 && slot < CYW_NET_MDNS_SERVICES && units[slot].used;
}

int net_mdns_txt(int slot, const mdns_txt_t *txt) {
    if (!slot_valid(slot) || !txt_valid(txt))
        return MDNS_E_ARGUMENT;
    units[slot].is.txt = *txt;
    if (net_mdns_ready()) {  // else the first announcement has it
        sys_untimeout(step, NULL);
        round_ = PROBES;
        step(NULL);
    }
    return 0;
}

void net_mdns_remove(int slot) {
    if (!slot_valid(slot))
        return;
    if (net_mdns_ready())
        send_goodbye(&units[slot]);
    units[slot].used = false;
}
