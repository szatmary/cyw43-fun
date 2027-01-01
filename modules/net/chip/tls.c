// SPDX-License-Identifier: MIT
// TLS between TCP and what is above it, see "TLS" in ../DESIGN.md. BearSSL does the handshake, tls_record.c the rest.
// net.c calls this for sockets with a name from tls_name(); HTTP, MQTT and the plain sockets only see plain text.
#include "net.h"
#include "clock.h"
#include "lwip/priv/tcp_priv.h"
#include "tls_client.h"
#include "tls_record.h"

CYW_SHARED(net_root_t, root);  // the handshake needs this root

enum {
    TIME_MS = 5000,        // for the time server, after TCP has connected
    HANDSHAKE_MS = 15000,  // without the wait for the handshake of another connection
    SLICE_US = 5000,       // then others get a turn
    TEXT_BYTES = 1024,     // plain text in a record of ours
    HELLO_BYTES = 512 + 325,  // in a handshake BearSSL reads records in pieces. This is the least that it takes
    WINDOW = 4 * TCP_MSS,  // the other side may send ahead. More than the small rings let TCP_WND be
    QUEUE_MOST = 4,        // small packets must not take the whole pool
    RECORDS = 4,
    WORK_STACK = 4608,
    UNUSED = 0x5354414b,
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
    tls_cipher_t writer;
    uint32_t filled;         // text in out[]
    uint32_t at, left;       // a finished record there, and what TCP does not have of it
    uint8_t out[TLS_BEFORE + TEXT_BYTES + TLS_AFTER];  // BearSSL has it in the handshake
#if TLS_KEEPS  // whole records, for protocols that run in the chip
    uint32_t kept, kept_out;
    bool kept_sure;
    uint8_t keep[TLS_RECORD_MAX];
#endif
} link_t;
static link_t links[CYW_NET_TLS_CONNECTIONS];

static br_hmac_drbg_context chance;
static bool seeded;

// ---- Work ---------------------------------------------------------------------------------------
// The engine of BearSSL checks certificates and keys inside of one call, and asks for roots there. In a
// handshake these calls run on a stack of their own, so that the main loop goes on meanwhile. All of this, 9 KB with the
// stack, is there once: one handshake runs at a time, and after it a connection only has its keys.

static struct {
    link_t *link;  // whose handshake it is, NULL = free
    br_ssl_client_context client;
    uint8_t in[HELLO_BYTES];
    void (*run)(br_ssl_engine_context *engine, size_t bytes);  // NULL = done
    size_t bytes;
    bool waits;    // for the Pico
    uint8_t *key;  // where the root goes
    uint32_t key_bytes;
    uint32_t since;
    uint32_t *stack, *main_stack;
} work;
static uint32_t work_stack[WORK_STACK / 4] __attribute__((aligned(8)));

__attribute__((naked, noinline)) static void change_stack(uint32_t **from, uint32_t *to) {
    __asm volatile("push {r4-r11, lr}\n str sp, [r0]\n mov sp, r1\n pop {r4-r11, pc}");
}

static void leave_work(void) {
    change_stack(&work.stack, work.main_stack);
}

static void work_loop(void) {
    for (;;) {
        work.run(&work.client.eng, work.bytes);
        work.run = NULL;
        leave_work();
    }
}

static void go_on(void) {
    work.since = cyw_time_us();
    change_stack(&work.main_stack, work.stack);
    if (work_stack[0] != UNUSED)
        __builtin_trap();  // WORK_STACK is too small
}

void tls_pause(void) {
    if (cyw_time_us() - work.since > SLICE_US)
        leave_work();
}

static void begin_work(link_t *l) {
    for (int k = 0; k < WORK_STACK / 4; k++)  // also erases the secrets of the last one
        work_stack[k] = UNUSED;
    work.link = l;
    work.stack = work_stack + WORK_STACK / 4 - 9;  // what change_stack() takes
    work.stack[8] = (uint32_t)work_loop | 1;
}

static void end_work(void) {
    uint32_t left = 0;
    while (left < WORK_STACK / 4 && work_stack[left] == UNUSED)
        left++;
    health.tls_stack_left = LWIP_MIN(health.tls_stack_left, left * 4);
    memset(&work, 0, sizeof work);
}

static uint32_t find_root(const uint8_t name[32], uint32_t index, uint8_t key[TLS_KEY_BYTES]) {
    memcpy(root.name, name, sizeof root.name);
    root.index = index;
    work.key = key;
    work.waits = true;
    publish();
    root.number++;
    while (work.waits)
        leave_work();
    work.since = cyw_time_us();
    return work.key_bytes;
}

// ---- Handshake ----------------------------------------------------------------------------------

static link_t *link_of(int i) {
    return sockets[i].tls;
}

static void run(void (*what)(br_ssl_engine_context *, size_t), size_t bytes) {
    work.run = what;
    work.bytes = bytes;
}

static bool shake_send(int i) {
    size_t n;
    uint8_t *b = br_ssl_engine_sendrec_buf(&work.client.eng, &n);
    n = b ? LWIP_MIN(n, tcp_sndbuf(sockets[i].tcp)) : 0;
    if (!n || tcp_write(sockets[i].tcp, b, n, TCP_WRITE_FLAG_COPY) != ERR_OK)
        return false;  // again after the next acknowledgement
    link_of(i)->sent += n;
    run(br_ssl_engine_sendrec_ack, n);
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
    run(br_ssl_engine_recvrec_ack, n);
    return true;
}

static void hello(int i) {
    link_t *l = link_of(i);
    uint8_t seed[32];
    begin_work(l);
    l->stage = TLS_SHAKES;
    l->begun = cyw_time_ms();
    tls_client_setup(&work.client, work.in, sizeof work.in, l->out, sizeof l->out);
    tls_client_check(&work.client, find_root, clock_now());
    br_hmac_drbg_generate(&chance, seed, sizeof seed);
    br_ssl_engine_inject_entropy(&work.client.eng, seed, sizeof seed);
    l->peer.port = sockets[i].tcp->remote_port;
    br_ssl_client_reset(&work.client, l->peer.name, tls_client_resume(&work.client, &l->peer, clock_now()));
}

static void ready(int i) {
    link_t *l = link_of(i);
    tls_client_remember(&work.client, &l->peer);
    tls_record_keys(&l->reader, &l->writer, &work.client.eng);
    end_work();
    l->stage = TLS_READY;
    if (status[i].state == NET_CONNECTS)
        status[i].state = NET_CONNECTED;
}

// ---- Records ------------------------------------------------------------------------------------

static void seal(link_t *l, int type, uint32_t bytes) {
    size_t n = bytes;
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
    return CYW_NET_RX_BYTES - tls_uncollected(i);
}

#if TLS_KEEPS
static uint32_t text_room(int i) {
    return sockets[i].protocol ? TLS_RECORD_MAX - link_of(i)->kept : ring_room(i);
}

static bool give_kept(int i) {
    link_t *l = link_of(i);
    uint32_t n = LWIP_MIN(l->kept - l->kept_out, sockets[i].room);
    if (n)
        net_received(i, l->keep + l->kept_out, n);
    sockets[i].room -= n;
    l->kept_out += n;
    if (l->kept_out < l->kept)
        return n;
    l->kept = l->kept_out = 0;
    l->kept_sure = false;
    return true;
}
#else
static uint32_t text_room(int i) {
    return ring_room(i);
}
#endif

// Text goes into the ring at once. The Pico may use it when rx_in gets there
static void give_text(int i, const uint8_t *data, uint32_t bytes) {
#if TLS_KEEPS
    if (sockets[i].protocol) {
        memcpy(link_of(i)->keep + link_of(i)->kept, data, bytes);
        link_of(i)->kept += bytes;
        return;
    }
#endif
    net_ring_put(i, status[i].rx_ahead, data, bytes);
    publish();
    status[i].rx_ahead += bytes;
}

static void text_is_genuine(int i) {
#if TLS_KEEPS
    if (sockets[i].protocol) {
        link_of(i)->kept_sure = true;
        return;
    }
#endif
    publish();
    status[i].rx_in = status[i].rx_ahead;
}

static bool take_text(int i) {
    link_t *l = link_of(i);
#if TLS_KEEPS
    if (l->kept_sure)
        return give_kept(i);
#endif
    if (!l->queue || l->peer_goodbye || l->unread)
        return false;
    uint32_t n;
    uint8_t *data = packet(l, &n);
    switch (tls_reader_take(&l->reader, data, &n, text_room(i))) {
    case TLS_TEXT:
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
        if (cyw_time_us() - start > SLICE_US) {
            l->more = true;
            return;
        }
        if (work.run && !work.waits)
            go_on();
        if (work.run)
            return;  // goes on in the next round
        if (br_ssl_engine_current_state(&work.client.eng) & BR_SSL_SENDAPP)
            ready(i);
        else if (!shake_send(i) && !shake_take(i))
            return;
    }
}

// ---- Connection ---------------------------------------------------------------------------------

static int error_of(int e) {
    switch (e) {
    case BR_ERR_X509_BAD_SERVER_NAME: return NET_E_NAME;
    case BR_ERR_X509_EXPIRED: return NET_E_DATE;
    case BR_ERR_X509_NOT_TRUSTED: return NET_E_TRUST;
    case BR_ERR_BAD_MAC:
    case BR_ERR_BAD_SIGNATURE:
    case BR_ERR_BAD_FINISHED: return NET_E_DAMAGED;
    default: return e > BR_ERR_X509_OK && e < BR_ERR_X509_NOT_TRUSTED ? NET_E_DAMAGED : NET_E_PROTOCOL;
    }
}

static void fail(int i, int e) {
    health.tls_error = e;
    net_give_up(i, error_of(e));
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

static bool keeps(const link_t *l) {
#if TLS_KEEPS
    return l->kept_sure;
#else
    return false;
#endif
}

static bool handshake_failed(int i) {
    uint32_t ms = cyw_time_ms() - link_of(i)->begun;
    if (!work.run && br_ssl_engine_current_state(&work.client.eng) & BR_SSL_CLOSED) {
        int e = br_ssl_engine_last_error(&work.client.eng);
        if (e)
            fail(i, e);
        else
            net_give_up(i, NET_E_PROTOCOL);  // a goodbye in the handshake, which anybody can send: there never was a connection
    } else if (ms > HANDSHAKE_MS)
        net_give_up(i, NET_E_TIMEOUT);
    else
        return false;
    return true;
}

void tls_round(int i) {
    link_t *l = link_of(i);
    struct tcp_pcb *p = sockets[i].tcp;
    if (!p || l->stage == TLS_CONNECTS)
        return;
    if (l->stage == TLS_WAITS) {
        if (clock_now() && !work.link)
            hello(i);
        else if (!clock_now() && cyw_time_ms() - l->begun > TIME_MS)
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
    else if (l->peer_goodbye && !sockets[i].protocol)
        net_finish(i, false);  // the goodbye of the server ends both directions
    else if (l->tcp_ended && !l->queue && !l->peer_goodbye && !keeps(l))
        net_give_up(i, NET_E_RESET);  // without a goodbye: somebody else may have cut it
}

bool tls_busy(int i) {
    const link_t *l = link_of(i);
    if (!sockets[i].tcp)
        return false;
    if (l->stage == TLS_WAITS)
        return clock_now() && !work.link;
    if (work.link == l && work.run)
        return !work.waits;
    return l->more || (sockets[i].room && keeps(l));
}

void tls_window(int i, uint32_t room) {
    sockets[i].room = room;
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
    if (work.link == l)
        end_work();
    memset(l, 0, sizeof *l);  // no keys stay
    l->used = true;
    l->peer = peer;
}

void tls_free(int i) {
    link_of(i)->used = false;
}

// ---- Calls of the Pico --------------------------------------------------------------------------

CYW_CALL(void, tls_seed, const uint8_t seed[NET_TLS_SEED_BYTES]) {
    br_hmac_drbg_init(&chance, &br_sha256_vtable, seed, NET_TLS_SEED_BYTES);
    health.tls_stack_left = WORK_STACK;
    seeded = true;
}

// Before connect(). trust: another number for each set of roots
CYW_CALL(int, tls_name, uint32_t i, const char name[CYW_NET_NAME], uint32_t trust) {
    if (!seeded || !*name || !net_used(i) || status[i].state != NET_OPEN)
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

// Answers root.number. 0 bytes = there is no such root
CYW_CALL(void, tls_root, uint32_t number, uint32_t bytes, const uint8_t key[NET_KEY_BYTES]) {
    if (number != root.number || !work.waits)
        return;
    memcpy(work.key, key, NET_KEY_BYTES);
    work.key_bytes = bytes;
    work.waits = false;
}

CYW_CALL(int, tls_time, uint32_t now) {
    return clock_set(now) ? NET_OK : NET_E_ARGUMENT;
}

_Static_assert((int)NET_KEY_BYTES == (int)TLS_KEY_BYTES && sizeof links[0].peer.name >= CYW_NET_NAME, "");
