// SPDX-License-Identifier: MIT
// TLS between TCP and what is above it, see "TLS" in docs/protocols.md. BearSSL does the handshake, tls_record.c the rest.
// net.c calls this for sockets with a name from tls_name(); what is above it only sees plain text.
#include "net.h"
#include "../base/side.h"
#include "../sockets/clock.h"
#include "lwip/priv/tcp_priv.h"
#include "tls_record.h"
#include "../sockets/tls_work.h"

enum {
    TEXT_BYTES = 1024,     // plain text in a record of ours
    WINDOW = 4 * TCP_MSS,  // the other side may send ahead. More than the small rings let TCP_WND be
    QUEUE_MOST = 4,        // small packets must not take the whole pool
    RECORDS = 4,
};

typedef enum {
    TLS_CONNECTS,  // TCP does
    TLS_WAITS,     // for the clock, and for the handshake of another connection
    TLS_SHAKES,
    TLS_READY,
} stage_t;

typedef struct net_tls {
    bool used, tcp_ended, goodbye;
    bool more;           // move() has stopped early, for the others
    bool peer_goodbye, asked, unread;  // the other side: has ended, wants a new handshake, sends to a closed socket
    stage_t stage;
    uint32_t begun;
    struct pbuf *queue;  // received, the first `taken` bytes are used
    uint32_t taken;
    // Plain text counts as acknowledged when its whole record is
    uint32_t sent, acknowledged;  // bytes of records, run freely
    uint32_t open;                // plain bytes in the record that TCP does not have completely
    struct {
        uint32_t end, plain;
    } records[RECORDS];
    uint32_t record_count;
    tls_peer_t peer;
    tls_reader_t reader;
    tls_writer_t writer;
    uint32_t filled;         // text in out[]
    uint32_t at, left;       // a finished record there, and what TCP does not have of it
    uint8_t out[TLS_BEFORE + TEXT_BYTES + TLS_AFTER];  // BearSSL has it in the handshake
} link_t;
static link_t links[CYW_NET_TLS_CONNECTIONS];

// ---- Handshake ----------------------------------------------------------------------------------

static link_t *link_of(int i) {
    return sockets[i].tls;
}

static bool shake_send(int i) {
    size_t n;
    uint8_t *b = br_ssl_engine_sendrec_buf(&work.client.eng, &n);
    n = b ? LWIP_MIN(n, tcp_sndbuf(sockets[i].tcp)) : 0;
    if (!n || tcp_write(sockets[i].tcp, b, n, TCP_WRITE_FLAG_COPY) != ERR_OK)
        return false;  // again after the next acknowledgement
    link_of(i)->sent += n;
    work_engine_moved(true, n);
    return true;
}

// Like tcp_recved(), which knows no window over TCP_WND
static void widen_window(struct tcp_pcb *p, uint32_t bytes) {
    p->rcv_wnd += bytes;
    if (tcp_update_rcv_ann_wnd(p) >= TCP_MSS) {
        tcp_ack_now(p);
        tcp_output(p);
    }
}

static void packet_used(int i, uint32_t bytes) {
    link_t *l = link_of(i);
    l->taken += bytes;
    if (l->taken == l->queue->len) {
        struct pbuf *first = l->queue;
        l->queue = first->next;
        if (l->queue)
            pbuf_ref(l->queue);
        pbuf_free(first);
        l->taken = 0;
    }
    widen_window(sockets[i].tcp, bytes);
}

static uint8_t *packet(const link_t *l, uint32_t *bytes) {
    *bytes = l->queue->len - l->taken;
    return (uint8_t *)l->queue->payload + l->taken;
}

// Never goes over the end of a record, so what follows the last one of the handshake stays for the reader
static bool shake_take(int i) {
    link_t *l = link_of(i);
    size_t room;
    uint8_t *b = br_ssl_engine_recvrec_buf(&work.client.eng, &room);
    if (!b || !l->queue)
        return false;
    uint32_t n;
    const uint8_t *from = packet(l, &n);
    n = LWIP_MIN(n, room);
    memcpy(b, from, n);
    packet_used(i, n);
    work_engine_moved(false, n);
    return true;
}

static void ready(int i) {
    link_t *l = link_of(i);
    tls_client_remember(&work.client, &l->peer);
    tls_client_keys(&l->reader, &l->writer, &work.client);
    work_end();
    l->stage = TLS_READY;
    if (status[i].state == NET_CONNECTS)
        status[i].state = NET_CONNECTED;
}

// ---- Records ------------------------------------------------------------------------------------

static void seal(link_t *l, int type, uint32_t bytes) {
    uint32_t n = bytes;
    l->at = tls_seal(&l->writer, type, l->out + TLS_BEFORE, &n) - l->out;
    l->left = n;
    l->filled = 0;
}

static void warn(link_t *l, int alert) {
    l->out[TLS_BEFORE] = 1;
    l->out[TLS_BEFORE + 1] = alert;
    seal(l, TLS_ALERT, 2);
}

static bool send_record(int i) {
    link_t *l = link_of(i);
    if (l->asked && !l->left && !l->filled) {
        l->asked = false;
        warn(l, TLS_NO_RENEGOTIATION);
    }
    uint32_t n = LWIP_MIN(l->left, tcp_sndbuf(sockets[i].tcp));
    if (!n || tcp_write(sockets[i].tcp, l->out + l->at, n, TCP_WRITE_FLAG_COPY) != ERR_OK)
        return false;  // again after the next acknowledgement
    l->at += n;
    l->left -= n;
    l->sent += n;
    if (l->open && !l->left) {
        if (l->record_count == RECORDS)
            l->record_count--;  // one acknowledgement for both
        else
            l->records[l->record_count].plain = 0;
        l->records[l->record_count].plain += l->open;
        l->records[l->record_count++].end = l->sent;
        l->open = 0;
    }
    return true;
}

static uint32_t ring_room(int i) {
    return CYW_NET_RX_BYTES - (net_swallows(i) ? 0 : tls_uncollected(i));
}

// Text goes into the ring at once. The Pico may use it when rx_in gets there
static void give_text(int i, const uint8_t *data, uint32_t bytes) {
    net_ring_put(i, status[i].rx_ahead, data, bytes);
    publish();
    status[i].rx_ahead += bytes;
}

static void text_is_genuine(int i) {
    publish();
    status[i].rx_in = status[i].rx_ahead;
}

static bool take_text(int i) {
    link_t *l = link_of(i);
    if (!l->queue || l->peer_goodbye || l->unread)
        return false;
    uint32_t n;
    uint8_t *data = packet(l, &n);
    switch (tls_reader_take(&l->reader, data, &n, ring_room(i))) {
    case TLS_TEXT:
        if (net_swallows(i))
            break;
        l->unread = status[i].state == NET_CLOSING;
        give_text(i, data, n);
        break;
    case TLS_SURE: text_is_genuine(i); break;
    case TLS_GOODBYE: l->peer_goodbye = true; break;
    case TLS_ASKS: l->asked = true; break;
    default: break;
    }
    if (n)
        packet_used(i, n);
    return n;
}

static void move(int i) {
    link_t *l = link_of(i);
    uint32_t start = cyw_time_us();
    l->more = false;
    for (;;) {
        if (l->stage == TLS_READY) {
            if (!send_record(i) && !take_text(i))
                return;
            continue;
        }
        if (cyw_time_us() - start > SIDE_SLICE_US) {
            l->more = true;
            return;
        }
        if (work_round())
            return;
        if (br_ssl_engine_current_state(&work.client.eng) & BR_SSL_SENDAPP)
            ready(i);
        else if (!shake_send(i) && !shake_take(i))
            return;
    }
}

// ---- Connection ---------------------------------------------------------------------------------

static void fail(int i, int e) {
    net_give_up(i, work_error(e));
}

void tls_connected(int i) {
    link_of(i)->stage = TLS_WAITS;
    link_of(i)->begun = cyw_time_ms();
    tcp_nagle_disable(sockets[i].tcp);
    widen_window(sockets[i].tcp, WINDOW - sockets[i].tcp->rcv_wnd);
}

err_t tls_received(int i, struct pbuf *b) {
    link_t *l = link_of(i);
    if (!b)
        l->tcp_ended = true;
    else if (!l->queue)
        l->queue = b;
    else if (pbuf_clen(l->queue) >= QUEUE_MOST)
        return ERR_MEM;  // lwIP gives it again later
    else
        pbuf_cat(l->queue, b);
    return ERR_OK;
}

uint32_t tls_acknowledged(int i, uint32_t bytes) {
    link_t *l = link_of(i);
    uint32_t done = 0, plain = 0;
    l->acknowledged += bytes;
    while (done < l->record_count && (int32_t)(l->acknowledged - l->records[done].end) >= 0)
        plain += l->records[done++].plain;
    l->record_count -= done;
    for (uint32_t k = 0; k < l->record_count; k++)
        l->records[k] = l->records[k + done];
    return plain;
}

static bool handshake_failed(int i) {
    int error = work_engine_failed();
    if (!error && cyw_time_ms() - link_of(i)->begun > TLS_HANDSHAKE_MS)
        error = NET_E_TIMEOUT;
    if (error)
        net_give_up(i, error);
    return error;
}

void tls_round(int i) {
    link_t *l = link_of(i);
    struct tcp_pcb *p = sockets[i].tcp;
    if (!p || l->stage == TLS_CONNECTS)
        return;
    if (l->stage == TLS_WAITS) {
        if (clock_now() && !work.owner) {
            l->stage = TLS_SHAKES;
            l->begun = cyw_time_ms();
            l->peer.port = sockets[i].tcp->remote_port;
            work_begin(l, &l->peer);
            work_engine(l->out, sizeof l->out);
        } else if (!clock_now() && cyw_time_ms() - l->begun > TLS_TIME_MS)
            net_give_up(i, NET_E_TIME);
        if (l->stage != TLS_SHAKES)
            return;
    }
    move(i);
    tcp_output(p);
    if (!l->queue && p->flags & TF_ACK_DELAY) {  // many servers wait for it before they send the rest
        tcp_ack_now(p);
        tcp_output(p);
    }
    if (l->stage == TLS_SHAKES && (handshake_failed(i) || work.run))
        return;
    if (l->reader.error)
        fail(i, l->reader.error);
    else if (l->unread)
        net_give_up(i, NET_OK);  // nobody will read it: the other side gets a reset
    else if (l->peer_goodbye && !sockets[i].end_received)
        net_ended(i);
    else if (l->peer_goodbye)
        net_finish(i, false);  // the goodbye of the server ends both directions
    else if (l->tcp_ended && !l->queue && !l->peer_goodbye)
        net_give_up(i, NET_E_RESET);  // without a goodbye: somebody else may have cut it
}

bool tls_busy(int i) {
    const link_t *l = link_of(i);
    if (!sockets[i].tcp)
        return false;
    if (l->stage == TLS_WAITS)
        return clock_now() && !work.owner;
    if (work.owner == l && work.run)
        return !work.waits;
    return l->more;
}

uint32_t tls_uncollected(int i) {
    return status[i].rx_ahead - pico[i].rx_out;
}

uint32_t tls_room(int i) {
    const link_t *l = link_of(i);
    return l->stage == TLS_READY && !l->left && !l->peer_goodbye ? TEXT_BYTES - l->filled : 0;
}

void tls_write(int i, const void *data, uint32_t bytes) {
    link_t *l = link_of(i);
    memcpy(l->out + TLS_BEFORE + l->filled, data, bytes);
    l->filled += bytes;
    l->open += bytes;
    if (l->filled == TEXT_BYTES)
        tls_flush(i);
}

void tls_flush(int i) {
    link_t *l = link_of(i);
    if (l->filled)
        seal(l, TLS_DATA, l->filled);
    send_record(i);
}

bool tls_goodbye(int i) {
    link_t *l = link_of(i);
    if (l->stage != TLS_READY)
        return true;
    tls_flush(i);
    if (!l->goodbye && !l->left) {
        l->goodbye = true;
        warn(l, TLS_CLOSE_NOTIFY);
        send_record(i);
    }
    if (l->left)
        return false;
    if (!l->queue)
        sockets[i].tcp->rcv_wnd = TCP_WND;  // else tcp_close() thinks that not all was read, and sends a reset
    return true;
}

void tls_over(int i) {
    link_t *l = link_of(i);
    tls_peer_t peer = l->peer;
    if (l->queue)
        pbuf_free(l->queue);
    if (work.owner == l)
        work_end();
    memset(l, 0, sizeof *l);  // no keys stay
    aead_forget();
    l->used = true;
    l->peer = peer;
}

void tls_free(int i) {
    link_of(i)->used = false;
}

// ---- Calls of the Pico --------------------------------------------------------------------------

// Before connect(). trust: another number for each set of roots
CYW_CALL(int, tls_name, uint32_t i, const char name[CYW_NET_NAME], uint32_t trust) {
    if (!work_seeded || !*name || !net_used(i) || status[i].state != NET_OPEN)
        return NET_E_STATE;
    if (sockets[i].kind != NET_TCP)
        return NET_E_UNSUPPORTED;
    for (int k = 0; k < CYW_NET_TLS_CONNECTIONS && !sockets[i].tls; k++)
        if (!links[k].used)
            sockets[i].tls = &links[k];
    if (!sockets[i].tls)
        return NET_E_SOCKETS;
    link_t *l = link_of(i);
    l->used = true;
    l->peer = (tls_peer_t){.trust = trust};
    memcpy(l->peer.name, name, CYW_NET_NAME - 1);
    return NET_OK;
}

// After tls_name(): the program decides about the server, or no longer
CYW_CALL(int, tls_verify, uint32_t i, bool on) {
    if (!net_used(i) || status[i].state != NET_OPEN || !sockets[i].tls)
        return NET_E_STATE;
    link_of(i)->peer.socket = i;
    link_of(i)->peer.decides = on;
    return NET_OK;
}

// TLS 1.3 is only there with CYW_NET_TIGHT
CYW_CALL(int, tls_version, uint32_t i, uint32_t least) {
    if (!net_used(i) || status[i].state != NET_OPEN || !link_of(i))
        return NET_E_STATE;
    return least == 0x0303 ? NET_OK : NET_E_UNSUPPORTED;
}

_Static_assert(sizeof links[0].peer.name >= CYW_NET_NAME, "");
