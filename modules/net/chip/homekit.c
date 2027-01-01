// SPDX-License-Identifier: MIT
// HomeKit between TCP and the Pico: drives the engine in ../homekit/hk_ip.c. The Pico has only the
// listening socket. Its connections never get to the Pico: the engine reads from their receive
// rings, and their send rings keep the encrypted bytes until they are acknowledged.
#include "net.h"
#include "monocypher.h"
#include "../homekit/hk_ip.h"
#include "../mdns/net_mdns.h"

_Static_assert(CYW_NET_RX_BYTES >= HK_IP_RING_MIN && CYW_NET_TX_BYTES >= HK_IP_SEND, "rings too small");
_Static_assert(CYW_NET_RX_BYTES >= sizeof(hk_store_t), "see homekit_store()");

// Phones leave without a word. This finds out within 4 minutes
enum { KEEP_IDLE_MS = 120000, KEEP_INTERVAL_MS = 30000, KEEP_COUNT = 4 };

// What homekit_begin() needs. It comes in parts, because the send ring is short
typedef struct {
    hk_table_t table;
    hk_store_t store;
    uint8_t random[HOMEKIT_RANDOM];
} start_t;

static hk_ip_t h;
static uint32_t start_bytes;  // so much of a start_t is in h.conn, which nobody uses until then
_Static_assert(sizeof(start_t) <= sizeof h.conn && _Alignof(hk_ip_conn_t) >= _Alignof(start_t), "");
static int service;     // of multicast DNS + 1, 0 = none
static bool told_paired;  // what the service says
static struct {
    uint8_t number;  // of the connection in the engine + 1, 0 = none
    uint32_t tx_in;  // end of what is in the send ring
} links[CYW_NET_SOCKETS];

static const net_protocol_t homekit;

// net.c does not tell when a connection of nobody's ends
static void reap(void) {
    for (int i = 0; i < CYW_NET_SOCKETS; i++) {
        if (!links[i].number || (sockets[i].protocol == &homekit && status[i].state != NET_FREE))
            continue;
        hk_ip_close(&h, links[i].number - 1);
        links[i].number = 0;
    }
}

static void accepted(int i) {
    struct tcp_pcb *p = sockets[i].tcp;
    reap();  // also if the last user of this socket was one of ours
    int old = hk_ip_dispensable(&h), n = hk_ip_open(&h, cyw_time_ms(), rings[i].rx, CYW_NET_RX_BYTES);
    if (n < 0 && old >= 0) {
        for (int k = 0; k < CYW_NET_SOCKETS; k++)
            if (links[k].number == old + 1)
                net_give_up(k, NET_OK);
        reap();
        n = hk_ip_open(&h, cyw_time_ms(), rings[i].rx, CYW_NET_RX_BYTES);
    }
    links[i].number = n + 1;  // 0: go_round() closes it
    links[i].tx_in = sockets[i].tx_given;
    tcp_nagle_disable(p);
    ip_set_option(p, SOF_KEEPALIVE);
    p->keep_idle = KEEP_IDLE_MS;
    p->keep_intvl = KEEP_INTERVAL_MS;
    p->keep_cnt = KEEP_COUNT;
}

static void received(int i, struct pbuf *b) {
    for (; b && links[i].number; b = b->next)
        hk_ip_rx(&h, links[i].number - 1, b->payload, b->len);
}

static void sent(int i, uint32_t bytes) {  // go_round() looks at sockets[i].unacked
}

static void transmit(int i) {
    for (;;) {
        const uint8_t *data;
        uint32_t used = links[i].tx_in - sockets[i].tx_given + sockets[i].unacked;
        uint32_t n = CYW_NET_TX_BYTES - used < HK_IP_SEND
                         ? 0
                         : hk_ip_tx(&h, links[i].number - 1, cyw_time_ms(), &data);
        if (!n)
            break;
        uint32_t at = links[i].tx_in % CYW_NET_TX_BYTES, first = LWIP_MIN(n, CYW_NET_TX_BYTES - at);
        memcpy(rings[i].tx + at, data, first);
        memcpy(rings[i].tx, data + first, n - first);
        links[i].tx_in += n;
    }
    net_send(i, links[i].tx_in);
}

static void go_round(int i) {
    if (!links[i].number) {
        net_give_up(i, NET_OK);  // all connections are in use
        return;
    }
    int k = links[i].number - 1;
    if (sockets[i].end_received)
        hk_ip_rx_end(&h, k);
    transmit(i);
    http_want_t want = hk_ip_poll(&h, k, cyw_time_ms());
    bool all_sent = links[i].tx_in == sockets[i].tx_given;
    if (want == HTTP_GO)
        net_window(i, hk_ip_room(&h, k));
    else if (want == HTTP_RESET)
        net_give_up(i, NET_OK);
    else if (want == HTTP_CLOSE && all_sent)
        net_finish(i, false);
    else if (all_sent)
        net_end(i);
}

static uint32_t spare(int i) {
    int k = links[i].number - 1;
    return k >= 0 && k == hk_ip_dispensable(&h) ? cyw_time_ms() - h.conn[k].since + 1 : 0;
}

// ---- Discovery ----------------------------------------------------------------------------------

static mdns_txt_t make_txt(void) {
    mdns_txt_t txt = {0};
    char text[HK_IP_RECORD];
    told_paired = hk_paired(&h.hk);
    for (uint32_t n = 0; hk_ip_record(&h.hk, n, text); n++)
        mdns_txt_put(&txt, text);  // all of them are at most 9 short ones and a model of 64 bytes: that fits
    return txt;
}

// The device needs a name in the network. If the application has not given one, it gets "homekit-" and its ID
static int need_host(void) {
    char id[HK_DEVICE_ID_TEXT], name[8 + 12 + 1] = "homekit-";
    if (*net_mdns_name())
        return 0;
    hk_device_id(&h.hk, id);
    for (int i = 0; i < 12; i++)
        name[8 + i] = id[i / 2 * 3 + i % 2];
    return net_mdns_host(name);
}

static void tell(int i) {
    status[i].head = (h.hk.store_wanted != h.hk.store_saved ? HOMEKIT_HAS_STORE : 0) |
                     (h.hk.news || h.hk.written ? HOMEKIT_HAS_NEWS : 0);
    status[i].reply = hk_paired(&h.hk);
}

static bool listens(int i) {
    reap();
    bool more = hk_work(&h.hk);
    tell(i);
    if (service && hk_paired(&h.hk) != told_paired) {
        mdns_txt_t txt = make_txt();
        net_mdns_txt(service - 1, &txt);
    }
    return more;
}

static void unlistens(int i) {
    if (service)
        net_mdns_remove(service - 1);
    service = 0;
    crypto_wipe(&h, sizeof h);
}

static const net_protocol_t homekit = {
    .accepted = accepted, .received = received, .sent = sent, .round = go_round, .spare = spare, .listens = listens,
    .unlistens = unlistens};

// ---- Calls of the Pico --------------------------------------------------------------------------

static bool ours(uint32_t i) {
    return net_used(i) && sockets[i].protocol == &homekit;
}

static bool in_use(void) {
    for (int i = 0; i < CYW_NET_SOCKETS; i++)
        if (sockets[i].protocol == &homekit)
            return true;
    return false;
}

// Takes the next part of a start_t out of the send ring. The first one is for a new accessory
CYW_CALL(int, homekit_part, uint32_t i, bool first) {
    if (!net_used(i) || status[i].state != NET_OPEN)
        return NET_E_STATE;
    if (in_use())
        return NET_E_IN_USE;
    if (first)
        start_bytes = 0;
    for (; status[i].tx_out != pico[i].tx_in; status[i].tx_out++) {
        uint8_t *byte = &rings[i].tx[status[i].tx_out % CYW_NET_TX_BYTES];
        if (start_bytes == sizeof(start_t))
            return NET_E_TOO_BIG;
        ((uint8_t *)h.conn)[start_bytes++] = *byte;
        *byte = 0;  // some of it is secret
    }
    return NET_OK;
}

// Before listen()
CYW_CALL(int, homekit_begin, uint32_t i) {
    const start_t *start = (const start_t *)h.conn;
    if (!net_used(i) || status[i].state != NET_OPEN || start_bytes != sizeof *start)
        return NET_E_STATE;
    bool good = hk_start(&h.hk, &start->table, &start->store, start->random, sizeof start->random);
    crypto_wipe(h.conn, sizeof h.conn);
    memset(links, 0, sizeof links);
    start_bytes = 0;
    if (!good)
        return NET_E_ARGUMENT;
    sockets[i].protocol = &homekit;
    return NET_OK;
}

// After listen()
CYW_CALL(int, homekit_announce, uint32_t i) {
    if (!ours(i) || status[i].state != NET_LISTENS)
        return NET_E_STATE;
    mdns_service_t s = {.type = "_hap._tcp", .port = status[i].local_port, .txt = make_txt()};
    const char *name = h.hk.table.text + h.hk.table.name;
    if (strlen(name) > MDNS_NAME_MAX)
        return NET_E_ARGUMENT;
    strcpy(s.name, name);
    int e = need_host(), slot = e ? e : net_mdns_add(&s);
    if (slot < 0)
        return slot == MDNS_E_FULL ? NET_E_SOCKETS : slot == MDNS_E_MEMORY ? NET_E_MEMORY : NET_E_ARGUMENT;
    service = slot + 1;
    return NET_OK;
}

// Returns HOMEKIT_NEWS_... for the next thing that happened
CYW_CALL(int, homekit_next, uint32_t i, homekit_news_t *news) {
    hk_value_t v;
    uint32_t id;
    int kind = HOMEKIT_NO_NEWS;
    if (!ours(i))
        return NET_E_STATE;
    *news = (homekit_news_t){0};
    if (h.hk.news & HK_NEWS_PAIRED) {
        h.hk.news &= ~HK_NEWS_PAIRED;
        news->value = hk_paired(&h.hk);
        kind = HOMEKIT_NEWS_PAIRED;
    } else if (h.hk.news & HK_NEWS_IDENTIFY) {
        h.hk.news &= ~HK_NEWS_IDENTIFY;
        kind = HOMEKIT_NEWS_IDENTIFY;
    } else if (hk_take_written(&h.hk, &id, &v)) {
        news->id = id;
        news->value = v.i;
        news->is_float = hk_is_float(&h.hk, id);
        kind = HOMEKIT_NEWS_WRITTEN;
    }
    tell(i);
    return kind;
}

CYW_CALL(int, homekit_set, uint32_t i, uint32_t id, int32_t bits, bool is_float) {
    if (!ours(i))
        return NET_E_STATE;
    hk_value_t v = {.i = bits};
    if (is_float != hk_is_float(&h.hk, id)) {
        if (is_float)
            return NET_E_ARGUMENT;
        v.f = bits;
    }
    return hk_set(&h.hk, id, v) ? NET_OK : NET_E_ARGUMENT;
}

// Puts the store at the start of the receive ring. Returns its number for homekit_saved()
CYW_CALL(int, homekit_store, uint32_t i) {
    if (!ours(i))
        return NET_E_STATE;
    memcpy(rings[i].rx, &h.hk.store, sizeof h.hk.store);
    return h.hk.store_wanted;
}

CYW_CALL(int, homekit_saved, uint32_t i, uint32_t number, bool failed) {
    if (!ours(i))
        return NET_E_STATE;
    memset(rings[i].rx, 0, sizeof h.hk.store);
    h.hk.store_failed = failed;
    h.hk.store_saved = number;
    tell(i);
    return NET_OK;
}
