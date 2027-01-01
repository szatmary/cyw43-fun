// SPDX-License-Identifier: MIT
// TLS between TCP and what is above it, see "TLS" in ../DESIGN.md. net.c calls this for sockets with a
// name from tls_name(); HTTP, MQTT and the plain sockets only see plain text.
#include "net.h"
#include "clock.h"
#include "lwip/priv/tcp_priv.h"
#include "tls_client.h"

CYW_SHARED(net_root_t, root);  // the handshake needs this root

enum {
    TIME_MS = 5000,        // for the time server, after TCP has connected
    HANDSHAKE_MS = 15000,  // for all of it, also waiting for the handshake of another connection
    SLICE_US = 5000,       // then others get a turn
    OUT_BYTES = 1024,      // plain text in a record of ours, BearSSL wants a power of two
    OUT_AROUND = 85,
    WINDOW = 4 * TCP_MSS,  // the other side may send ahead. More than the small rings let TCP_WND be
    QUEUE_MOST = 4,        // small packets must not take the whole pool
    RECORDS = 4,
    WORK_STACK = 4608,
    UNUSED = 0x5354414b,
};

typedef enum {
    TLS_CONNECTS,  // TCP does
    TLS_NO_TIME,   // waits for the clock
    TLS_HELLO,     // ClientHello is on its way. Goes on when the server has answered and work is free
    TLS_SHAKES,
    TLS_READY,
} stage_t;

typedef struct net_tls {
    bool used, tcp_ended, goodbye;
    bool more;  // move() has stopped early, for the others
    stage_t stage;
    uint32_t begun;
    struct pbuf *queue;  // received, BearSSL has taken the first `taken` bytes
    uint32_t taken;
    // Plain text counts as acknowledged when its whole record is
    uint32_t sent, acknowledged;  // bytes of records, run freely
    uint32_t open;                // plain bytes in the record that TCP does not have completely
    struct {
        uint32_t end, plain;
    } records[RECORDS];
    uint32_t record_count;
    tls_peer_t peer;
    br_ssl_client_context client;
    uint8_t in[BR_SSL_BUFSIZE_INPUT], out[OUT_BYTES + OUT_AROUND];
} link_t;
static link_t links[CYW_NET_TLS_CONNECTIONS];

static br_hmac_drbg_context chance;
static bool seeded;

// ---- Work ---------------------------------------------------------------------------------------
// The engine of BearSSL checks certificates and keys inside of one call, and asks for roots there. In a
// handshake these calls run on a stack of their own, so that the main loop goes on meanwhile.

static struct {
    link_t *link;  // whose handshake it is, NULL = free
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
        work.run(&work.link->client.eng, work.bytes);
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

// ---- Records ------------------------------------------------------------------------------------

static link_t *link_of(int i) {
    return sockets[i].tls;
}

static void use(link_t *l, void (*run)(br_ssl_engine_context *, size_t), size_t bytes) {
    if (l->stage != TLS_SHAKES) {
        run(&l->client.eng, bytes);
        return;
    }
    work.run = run;
    work.bytes = bytes;
}

static bool send_record(int i) {
    link_t *l = link_of(i);
    size_t n;
    uint8_t *b = br_ssl_engine_sendrec_buf(&l->client.eng, &n);
    if (!b)
        return false;
    n = LWIP_MIN(n, tcp_sndbuf(sockets[i].tcp));
    if (!n || tcp_write(sockets[i].tcp, b, n, TCP_WRITE_FLAG_COPY) != ERR_OK)
        return false;  // again after the next acknowledgement
    l->sent += n;
    use(l, br_ssl_engine_sendrec_ack, n);
    if (l->open && !br_ssl_engine_sendrec_buf(&l->client.eng, &n)) {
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

// Like tcp_recved(), which knows no window over TCP_WND
static void widen_window(struct tcp_pcb *p, uint32_t bytes) {
    p->rcv_wnd += bytes;
    if (tcp_update_rcv_ann_wnd(p) >= TCP_MSS) {
        tcp_ack_now(p);
        tcp_output(p);
    }
}

static bool take_record(link_t *l, struct tcp_pcb *p) {
    size_t n;
    uint8_t *b = br_ssl_engine_recvrec_buf(&l->client.eng, &n);
    if (!b || !l->queue)
        return false;
    if (l->stage == TLS_HELLO) {
        if (work.link)
            return false;  // another handshake goes on
        begin_work(l);
        tls_client_check(&l->client, find_root, clock_now());
        l->stage = TLS_SHAKES;
    }
    n = LWIP_MIN(n, l->queue->len - l->taken);
    memcpy(b, (uint8_t *)l->queue->payload + l->taken, n);
    l->taken += n;
    if (l->taken == l->queue->len) {
        struct pbuf *first = l->queue;
        l->queue = first->next;
        if (l->queue)
            pbuf_ref(l->queue);
        pbuf_free(first);
        l->taken = 0;
    }
    widen_window(p, n);
    use(l, br_ssl_engine_recvrec_ack, n);
    return true;
}

static bool give_text(int i) {
    br_ssl_engine_context *g = &link_of(i)->client.eng;
    size_t n;
    uint8_t *b = br_ssl_engine_recvapp_buf(g, &n);
    n = b ? LWIP_MIN(n, sockets[i].room) : 0;
    if (!n)
        return false;
    net_received(i, b, n);
    sockets[i].room -= n;
    br_ssl_engine_recvapp_ack(g, n);
    return true;
}

static void move(int i) {
    link_t *l = link_of(i);
    uint32_t start = cyw_time_us();
    l->more = false;
    for (;;) {
        if (l->stage == TLS_SHAKES && cyw_time_us() - start > SLICE_US) {
            l->more = true;
            return;
        }
        if (work.link == l && work.run) {
            if (!work.waits)
                go_on();
            if (work.run)
                return;  // goes on in the next round
        }
        if (!send_record(i) && !give_text(i) && !take_record(l, sockets[i].tcp))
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

static void hello(int i) {
    link_t *l = link_of(i);
    uint8_t seed[32];
    tls_client_setup(&l->client, l->in, sizeof l->in, l->out, sizeof l->out);
    br_hmac_drbg_generate(&chance, seed, sizeof seed);
    br_ssl_engine_inject_entropy(&l->client.eng, seed, sizeof seed);
    l->peer.port = sockets[i].tcp->remote_port;
    l->stage = TLS_HELLO;
    if (!br_ssl_client_reset(&l->client, l->peer.name, tls_client_resume(&l->client, &l->peer, clock_now())))
        fail(i, br_ssl_engine_last_error(&l->client.eng));
}

static void ready(int i) {
    link_t *l = link_of(i);
    tls_client_remember(&l->client, &l->peer);
    end_work();
    l->stage = TLS_READY;
    if (status[i].state == NET_CONNECTS)
        status[i].state = NET_CONNECTED;
}

void tls_connected(int i) {
    link_of(i)->stage = TLS_NO_TIME;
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

void tls_round(int i) {
    link_t *l = link_of(i);
    struct tcp_pcb *p = sockets[i].tcp;
    uint32_t ms = cyw_time_ms() - l->begun;
    if (!p || l->stage == TLS_CONNECTS)
        return;
    if (l->stage == TLS_NO_TIME) {
        if (clock_now())
            hello(i);
        else if (ms > TIME_MS)
            net_give_up(i, NET_E_TIME);
        if (!sockets[i].tcp || l->stage == TLS_NO_TIME)
            return;
    }
    move(i);
    tcp_output(p);
    if (!l->queue && p->flags & TF_ACK_DELAY) {  // many servers wait for it before they send the rest
        tcp_ack_now(p);
        tcp_output(p);
    }
    if (work.link == l && work.run) {
        if (ms > HANDSHAKE_MS)
            net_give_up(i, NET_E_TIMEOUT);
        return;
    }
    br_ssl_engine_context *g = &l->client.eng;
    uint32_t state = br_ssl_engine_current_state(g);
    if (state & BR_SSL_CLOSED) {
        int e = br_ssl_engine_last_error(g);
        if (e)
            fail(i, e);
        else if (l->stage != TLS_READY)
            net_give_up(i, NET_E_PROTOCOL);  // a goodbye in the handshake, which anybody can send: there never was a connection
        else if (!sockets[i].end_received)
            net_ended(i);
        else if (!sockets[i].protocol)
            net_finish(i, false);  // the goodbye of the server ends both directions
        return;
    }
    if (l->stage == TLS_SHAKES && state & BR_SSL_SENDAPP)
        ready(i);
    if (status[i].state == NET_CLOSING && state & BR_SSL_RECVAPP)
        net_give_up(i, NET_OK);  // nobody will read it: the other side gets a reset
    else if (l->tcp_ended && !l->queue && !(state & BR_SSL_RECVAPP))
        net_give_up(i, NET_E_RESET);  // without a goodbye: somebody else may have cut it
    else if (l->stage != TLS_READY && ms > HANDSHAKE_MS)
        net_give_up(i, NET_E_TIMEOUT);
}

bool tls_busy(int i) {
    const link_t *l = link_of(i);
    size_t n;
    if (!sockets[i].tcp || l->stage < TLS_HELLO)
        return false;
    if (work.link == l && work.run)
        return !work.waits;
    if (l->more)
        return true;
    return sockets[i].room && br_ssl_engine_recvapp_buf(&l->client.eng, &n);
}

void tls_window(int i, uint32_t room) {
    sockets[i].room = room;
}

uint32_t tls_room(int i) {
    size_t n = 0;
    if (link_of(i)->stage != TLS_READY || !br_ssl_engine_sendapp_buf(&link_of(i)->client.eng, &n))
        return 0;
    return n;
}

void tls_write(int i, const void *data, uint32_t bytes) {
    link_t *l = link_of(i);
    size_t n;
    memcpy(br_ssl_engine_sendapp_buf(&l->client.eng, &n), data, bytes);
    br_ssl_engine_sendapp_ack(&l->client.eng, bytes);  // a full record is ready to go
    l->open += bytes;
    while (send_record(i)) {
    }
}

void tls_flush(int i) {
    br_ssl_engine_flush(&link_of(i)->client.eng, 0);
    while (send_record(i)) {
    }
}

bool tls_goodbye(int i) {
    link_t *l = link_of(i);
    size_t n;
    if (l->stage != TLS_READY)
        return true;
    tls_flush(i);
    if (!l->goodbye && !br_ssl_engine_sendrec_buf(&l->client.eng, &n)) {
        l->goodbye = true;
        br_ssl_engine_close(&l->client.eng);
        while (send_record(i)) {
        }
    }
    if (!l->goodbye || br_ssl_engine_sendrec_buf(&l->client.eng, &n))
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
