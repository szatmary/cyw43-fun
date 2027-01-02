// SPDX-License-Identifier: MIT
// ESPHome's native API between TCP and the rings: drives the engine in ../esphome. The socket that listens is the
// device. Its rings have records, see ../esphome/esphome_types.h; the connections use their rings as buffers and
// never come to the Pico.
#include "../../../firmware/lwip/net.h"
#include "../esphome_conn.h"
#include "../../mdns/net_mdns.h"
#include "crypto_random.h"
#include "monocypher.h"

enum { NONE = 0xff };
_Static_assert(CYW_NET_RX_BYTES % sizeof(esphome_command_t) == 0, "a command must not go over the end of the ring");

static esphome_device_t device;
static crypto_random_t random;
static int service = -1;
static esphome_conn_t conns[CYW_NET_ESPHOME_CLIENTS];
static uint8_t conn_of[CYW_NET_SOCKETS];

static const net_protocol_t esphome;

static esphome_conn_t *conn(int i) {  // NULL = no connection of this device
    return sockets[i].protocol == &esphome && conn_of[i] != NONE ? &conns[conn_of[i]] : NULL;
}

// ---- Connections --------------------------------------------------------------------------------

static uint32_t spare(int i) {  // who has not said hello yet may go
    const esphome_conn_t *c = conn(i);
    return c && !c->greeted ? (cyw_time_ms() - c->began) | 1 : 0;
}

static bool conn_used(int k) {
    for (int i = 0; i < CYW_NET_SOCKETS; i++)
        if (conn(i) == &conns[k])
            return true;
    return false;
}

static int find_conn(void) {
    for (int k = 0; k < CYW_NET_ESPHOME_CLIENTS; k++)
        if (!conn_used(k))
            return k;
    int oldest = -1;
    for (int i = 0; i < CYW_NET_SOCKETS; i++)
        if (spare(i) && (oldest < 0 || spare(i) > spare(oldest)))
            oldest = i;
    if (oldest < 0)
        return NONE;
    int k = conn_of[oldest];
    net_give_up(oldest, NET_OK);
    return k;
}

static void accepted(int i) {
    conn_of[i] = NONE;  // while find_conn() looks
    int k = conn_of[i] = find_conn();
    if (k == NONE)
        return;  // the next round ends it
    esphome_conn_forget(&conns[k], &device);  // of the last one in this place
    esphome_conn_open(&conns[k], rings[i].rx, CYW_NET_RX_BYTES, rings[i].tx, CYW_NET_TX_BYTES, cyw_time_ms());
    tcp_nagle_disable(sockets[i].tcp);  // a state would wait for the acknowledgement of the last one
}

static void received(int i, const uint8_t *data, uint32_t bytes) {
    if (conn(i))
        esphome_conn_rx(conn(i), data, bytes);
}

static void sent(int i, uint32_t bytes) {
    esphome_conn_acked(conn(i), bytes);
}

static void transmit(int i) {
    esphome_conn_t *c = conn(i);
    const uint8_t *data;
    uint32_t bytes;
    bool moved = false;
    while ((bytes = LWIP_MIN(esphome_conn_tx(c, &data), net_writable(i))) && net_write(i, data, bytes, 0)) {
        esphome_conn_given(c, bytes);
        moved = true;
    }
    if (moved)
        net_flush(i);
}

static void tell(int listener) {
    publish();
    status[listener].rx_in = device.ring_in;
    uint32_t n = 0;
    for (int i = 0; i < CYW_NET_SOCKETS; i++)
        n += conn(i) && conn(i)->subscribed;
    status[listener].head = n;
}

static void go_round(int i) {
    esphome_conn_t *c = conn(i);
    if (!c) {
        net_give_up(i, NET_OK);
        return;
    }
    int listener = sockets[i].listener - 1;  // -1 = the device is closed, and the connection says goodbye
    if (listener >= 0)
        device.ring_out = pico[listener].rx_out;
    esphome_want_t want = esphome_conn_round(c, &device, cyw_time_ms());
    if (listener >= 0)
        tell(listener);
    transmit(i);
    if (want == ESPHOME_RESET)
        net_give_up(i, NET_E_PROTOCOL);
    else {
        net_window(i, esphome_conn_room(c));
        if (want == ESPHOME_CLOSE || sockets[i].end_received)
            net_finish(i, false);
    }
}

// ---- Device -------------------------------------------------------------------------------------

static uint32_t ring_take(int i, uint32_t at, void *to, uint32_t bytes) {
    for (uint32_t k = 0; k < bytes; k++)
        ((uint8_t *)to)[k] = rings[i].tx[(at + k) % CYW_NET_TX_BYTES];
    return at + ((bytes + 3) & ~3u);
}

static void on_record(const esphome_record_t *r, const uint8_t *data) {
    bool news = r->entity != ESPHOME_LOG && esphome_device_state(&device, r->entity, data, r->bytes);
    for (int i = 0; i < CYW_NET_SOCKETS; i++)
        if (conn(i) && news)
            esphome_conn_news(conn(i), r->entity);
        else if (conn(i) && r->entity == ESPHOME_LOG)
            esphome_conn_log(conn(i), r->level, (const char *)data, r->bytes);
}

// net.c does not tell when a connection of nobody's ends
static void reap(void) {
    for (int k = 0; k < CYW_NET_ESPHOME_CLIENTS; k++)
        if (!conn_used(k))
            esphome_conn_forget(&conns[k], &device);
}

static bool listens(int i) {
    reap();
    if (device.is.encrypted && esphome_device_needs_keys(&device)) {
        uint8_t secret[32];
        crypto_random(&random, secret, sizeof secret);
        esphome_device_make_keys(&device, secret);
        crypto_wipe(secret, sizeof secret);
    }
    bool more = esphome_device_work(&device);
    esphome_device_time(&device, cyw_time_ms());
    bool moved = false;
    while (status[i].tx_out != pico[i].tx_in) {
        esphome_record_t r;
        uint8_t data[LWIP_MAX(ESPHOME_TEXT_MAX, sizeof(esphome_state_t))];
        uint32_t at = ring_take(i, status[i].tx_out, &r, sizeof r);
        at = ring_take(i, at, data, LWIP_MIN(r.bytes, sizeof data));
        on_record(&r, data);
        publish();
        status[i].tx_out = at;
        moved = true;
    }
    for (int k = 0; k < CYW_NET_SOCKETS && moved; k++)  // now, and not after the next sleep
        if (conn(k) && status[k].state == NET_CONNECTED)
            go_round(k);
    tell(i);
    return more;
}

static void stop(int i) {
    for (int k = 0; k < CYW_NET_SOCKETS; k++)
        if (sockets[k].listener == i + 1 && conn(k)) {
            esphome_conn_bye(conn(k));
            sockets[k].listener = 0;  // go_round() sends the rest
        }
    if (service >= 0)
        net_mdns_remove(service);
    service = -1;
}

static const net_protocol_t esphome = {.accepted = accepted, .listens = listens, .stop = stop, .received = received,
                                       .sent = sent, .round = go_round, .spare = spare};

// ---- Calls of the Pico --------------------------------------------------------------------------

// For a bound socket. Then come the entities, listen() and esphome_start()
CYW_CALL(int, esphome_open, uint32_t i, const esphome_setup_t *setup) {
    if (!net_used(i) || status[i].state != NET_OPEN)
        return NET_E_STATE;
    for (int k = 0; k < CYW_NET_SOCKETS; k++)
        if (sockets[k].protocol == &esphome && sockets[k].owned)
            return NET_E_IN_USE;
    if (!esphome_device_open(&device, setup, rings[i].rx, CYW_NET_RX_BYTES, status[i].rx_in))
        return NET_E_ARGUMENT;
    crypto_random_add(&random, setup->seed, sizeof setup->seed);
    conn_of[i] = NONE;
    sockets[i].protocol = &esphome;
    return NET_OK;
}

CYW_CALL(int, esphome_add, const esphome_entity_setup_t *entity) {
    int n = esphome_device_add(&device, entity);
    return n == -1 ? NET_E_MEMORY : n < 0 ? NET_E_ARGUMENT : n;
}

static bool text(mdns_txt_t *to, const char *key, const char *value) {
    char item[32 + ESPHOME_NAME_MAX + 1];
    strcpy(item, key);
    strcat(item, value);
    return mdns_txt_put(to, item);
}

CYW_CALL(int, esphome_start, uint32_t i) {
    if (!net_used(i) || sockets[i].protocol != &esphome || status[i].state != NET_LISTENS)
        return NET_E_STATE;
    const esphome_setup_t *s = &device.is;
    mdns_service_t m = {.type = "_esphomelib._tcp", .port = s->port};
    char mac[18];
    strcpy(m.name, s->name);
    esphome_mac_text(&device, mac, "0123456789abcdef", "");
    if (!text(&m.txt, "mac=", mac) || !text(&m.txt, "friendly_name=", s->friendly_name) ||
        !text(&m.txt, "project_name=cyw43-fun.", s->model) || !text(&m.txt, "project_version=", s->version) ||
        (s->encrypted && !text(&m.txt, "api_encryption=", "Noise_NNpsk0_25519_ChaChaPoly_SHA256")))
        return NET_E_TOO_BIG;
    int e = net_mdns_host(s->name);
    if (!e)
        service = e = net_mdns_add(&m);
    return e >= 0 ? NET_OK : e == MDNS_E_FULL ? NET_E_SOCKETS : e == MDNS_E_MEMORY ? NET_E_MEMORY : NET_E_ARGUMENT;
}

CYW_CALL(uint32_t, esphome_time) {
    return esphome_device_time(&device, cyw_time_ms());
}
