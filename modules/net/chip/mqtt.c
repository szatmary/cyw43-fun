// SPDX-License-Identifier: MIT
// MQTT between TCP and the rings: drives the engine in ../mqtt/mqtt_conn.c.
#include "net.h"
#include "../mqtt/mqtt_conn.h"

static struct {
    mqtt_conn_t conn;
    uint32_t ip, port;
    bool started, told_end;
} brokers[CYW_NET_MQTT_CLIENTS];
static uint8_t broker_of[CYW_NET_SOCKETS];

static const net_protocol_t mqtt;

static int error_of(const mqtt_conn_t *c) {
    switch (c->error) {
    case 0: return NET_OK;
    case MQTT_E_TIMEOUT: return NET_E_TIMEOUT;
    case MQTT_E_CUT: return NET_E_RESET;
    case MQTT_E_PROTOCOL: return NET_E_PROTOCOL;
    case MQTT_E_UNAVAILABLE: return NET_E_REFUSED;
    case MQTT_E_ACCESS: return NET_E_ACCESS;
    case MQTT_E_TOO_BIG: return NET_E_TOO_BIG;
    default: return NET_E_ARGUMENT;
    }
}

static void tell(int i) {
    mqtt_conn_t *c = &brokers[broker_of[i]].conn;
    status[i].head = c->connected ? 1 + c->session : 0;
    status[i].reply = (uint32_t)c->answered << 16 | c->answer;
    status[i].tx_out = mqtt_conn_tx_out(c, sockets[i].unacked);
    publish();
    status[i].rx_in = c->in.out;
}

static void received(int i, struct pbuf *b) {
    for (; b; b = b->next)
        mqtt_conn_rx(&brokers[broker_of[i]].conn, b->payload, b->len);
}

static void sent(int i, uint32_t bytes) {  // go_round() looks at sockets[i].unacked
}

static void transmit(int i) {
    mqtt_conn_t *c = &brokers[broker_of[i]].conn;
    bool moved = false;
    for (;;) {
        mqtt_piece_t p = mqtt_conn_tx(c);
        if (!p.bytes)
            break;
        uint32_t n = LWIP_MIN(p.bytes, tcp_sndbuf(sockets[i].tcp));
        if (!n || !net_write(i, p.data, n, p.copy ? TCP_WRITE_FLAG_COPY | TCP_WRITE_FLAG_MORE : 0)) {
            mqtt_conn_tx_done(c, 0);
            break;
        }
        mqtt_conn_tx_done(c, n);
        moved = true;
    }
    if (moved)
        tcp_output(sockets[i].tcp);
}

static void go_round(int i) {
    int k = broker_of[i];
    mqtt_conn_t *c = &brokers[k].conn;
    if (!brokers[k].started) {
        brokers[k].started = true;
        mqtt_conn_start(c, cyw_time_ms());
        tcp_nagle_disable(sockets[i].tcp);  // a small message would wait for the acknowledgement of the last one
    }
    if (sockets[i].end_received && !brokers[k].told_end) {
        brokers[k].told_end = true;
        mqtt_conn_rx_end(c);
    }
    if (sockets[i].owned)
        mqtt_conn_pico(c, pico[i].rx_out, pico[i].tx_in);
    transmit(i);
    mqtt_want_t want = mqtt_conn_poll(c, cyw_time_ms());
    tell(i);
    if (want == MQTT_GO)
        net_window(i, mqtt_conn_room(c));
    else if (want == MQTT_CLOSE)
        net_finish(i, false);
    else
        net_give_up(i, error_of(c));
}

static int gone(int i, int error) {
    mqtt_conn_t *c = &brokers[broker_of[i]].conn;
    if (brokers[broker_of[i]].started)
        tell(i);
    status[i].head = 0;
    return c->error ? error_of(c) : error ? error : NET_E_RESET;
}

static void closed(int i) {
    mqtt_conn_t *c = &brokers[broker_of[i]].conn;
    mqtt_conn_pico(c, pico[i].rx_out, pico[i].tx_in);
    mqtt_conn_close(c);
}

static void end(int i) {  // the Pico has no shutdown() for it
}

static uint32_t spare(int i) {
    return 0;
}

static const net_protocol_t mqtt = {
    .received = received, .sent = sent, .round = go_round, .end = end, .close = closed, .gone = gone, .spare = spare};

static int find_broker(void) {
    for (int k = 0; k < CYW_NET_MQTT_CLIENTS; k++) {
        bool used = false;
        for (int i = 0; i < CYW_NET_SOCKETS; i++)
            used |= sockets[i].protocol == &mqtt && broker_of[i] == k;
        if (!used)
            return k;
    }
    return NET_E_SOCKETS;
}

static int go_connect(int i) {
    int k = broker_of[i];
    brokers[k].started = brokers[k].told_end = false;
    int e = net_connect(i, brokers[k].ip, brokers[k].port);
    if (e == NET_OK)
        status[i].state = NET_CONNECTS;
    return e;
}

// ---- Calls of the Pico --------------------------------------------------------------------------

// The texts of the setup are in the send ring
CYW_CALL(int, mqtt_open, uint32_t i, uint32_t ip, uint32_t port, const mqtt_setup_t *setup) {
    if (!net_used(i) || status[i].state != NET_OPEN)
        return NET_E_STATE;
    int k = find_broker();
    if (k < 0)
        return k;
    mqtt_rings_t r = {rings[i].rx, rings[i].tx, CYW_NET_RX_BYTES, CYW_NET_TX_BYTES, status[i].rx_in, status[i].tx_out};
    int e = mqtt_conn_open(&brokers[k].conn, &r, setup);
    if (e)
        return e == MQTT_E_TOO_BIG ? NET_E_TOO_BIG : NET_E_ARGUMENT;
    broker_of[i] = k;
    brokers[k].ip = ip;
    brokers[k].port = port;
    sockets[i].protocol = &mqtt;
    return go_connect(i);
}

// After the connection has ended, and the Pico has set rx_out to rx_in
CYW_CALL(int, mqtt_again, uint32_t i) {
    if (!net_used(i) || sockets[i].protocol != &mqtt || status[i].state != NET_ENDED)
        return NET_E_STATE;
    int e = net_renew(i);
    return e ? e : go_connect(i);
}
