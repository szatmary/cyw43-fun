// SPDX-License-Identifier: MIT
// Received records with CYW_NET_TIGHT, for tests/tls_native.py: tls_pieces rounds seed. The records of two connections come
// in segments of any size, and the Pico gets places in them from firmware/sockets/tls_tight.c. It must get the right text
// in the right order, nothing of a record that somebody has changed or of what follows it, and the text must stay where it
// is until the Pico has read it. At the end all blocks are free.
#include "../firmware/sockets/tls_tight.c"
#include "tcpip/packets.h"

enum { HEADERS = 54, MOST_BYTES = 60000, CONNECTIONS = 2 };
_Static_assert(CYW_NET_TLS_CONNECTIONS == CONNECTIONS, "");

// What tls_tight.c and the pool need, but not in this test
tip_t tip;
tls_shake_t work;
void work_begin(const void *owner, const tls_peer_t *peer, uint8_t *out, uint32_t out_bytes) {}
void work_run(void (*what)(br_ssl_engine_context *, size_t), size_t bytes) {}
bool work_round(void) { return false; }
void work_end(void) {}
int work_failed(void) { return 0; }
int work_error(int error) { return NET_E_PROTOCOL; }
void tls_client_remember(const br_ssl_client_context *c, const tls_peer_t *peer) {}
uint32_t clock_now(void) { return 0; }
unsigned br_ssl_engine_current_state(const br_ssl_engine_context *c) { return 0; }
unsigned char *br_ssl_engine_sendrec_buf(const br_ssl_engine_context *c, size_t *n) { return NULL; }
unsigned char *br_ssl_engine_recvrec_buf(const br_ssl_engine_context *c, size_t *n) { return NULL; }
void br_ssl_engine_sendrec_ack(br_ssl_engine_context *c, size_t n) {}
void br_ssl_engine_recvrec_ack(br_ssl_engine_context *c, size_t n) {}
uint8_t *tip_frame_new(uint32_t bytes) { return NULL; }
bool tip_frame_send(uint32_t net) { return false; }

typedef struct {
    net_tls_t *tls;
    tip_socket_t *s;
    tls_keys_t keys;                          // of the server
    uint8_t wire[2 * MOST_BYTES], text[MOST_BYTES];
    uint32_t wired, sent, texted;
    uint32_t good;                            // so much of the text may be shown
    bool changed, goodbye, asked, closed;
    struct {
        const uint8_t *at;
        uint32_t text, bytes;
    } places[NET_RX_PLACES];
    uint32_t first, next, shown;
} side_t;
static side_t sides[CONNECTIONS];
static uint32_t state, shown, changed;

static uint32_t chance(uint32_t below) {
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    return state % below;
}

static void add_record(side_t *d, int type, const uint8_t *text, size_t n) {
    uint8_t record[TLS_BEFORE + TEXT_MAX + 1 + TLS_AFTER];
    memcpy(record + TLS_BEFORE, text, n);
    const uint8_t *from = tls_seal(&d->keys, type, record + TLS_BEFORE, &n);
    MUST(d->wired + n <= sizeof d->wire);
    memcpy(d->wire + d->wired, from, n);
    d->wired += n;
}

static void add_text(side_t *d, uint32_t n) {
    for (uint32_t i = 0; i < n; i++)
        d->text[d->texted + i] = chance(256);
    add_record(d, TLS_DATA, d->text + d->texted, n);
    d->texted += n;
    if (!d->changed)
        d->good = d->texted;
}

static void begin(side_t *d) {
    memset(d, 0, sizeof *d);
    d->s = &tip.sockets[d - sides];
    d->s->state = TIP_OPEN;
    d->tls = tls_open((const char[CYW_NET_NAME]){"server"}, 1);
    d->keys = (tls_keys_t){.aes_bytes = (const uint8_t[]){0, 16, 32}[chance(3)]};
    for (uint32_t i = 0; i < sizeof d->keys.key; i++)
        d->keys.key[i] = chance(256);
    for (uint32_t i = 0; i < sizeof d->keys.iv; i++)
        d->keys.iv[i] = chance(256);
    d->tls->reader.keys = d->tls->writer = d->keys;
    d->tls->writer.key[0] ^= 1;
    d->tls->stage = READY;
    uint32_t change = chance(2) ? chance(12) : ~0u;  // the number of a record
    for (uint32_t i = 1 + chance(12), k = 0; i; i--, k++) {
        uint32_t start = d->wired;
        if (k == change) {
            d->changed = true;
            bool longer = !chance(4);
            add_text(d, longer ? TEXT_MAX + 1 : 1 + chance(1000));
            if (!longer)  // the header stays right, so the whole record must come before it can be seen
                d->wire[start + 5 + chance(d->wired - start - 5)] ^= 1 << chance(8);
        } else if (chance(8)) {
            add_text(d, chance(3) ? 1 + chance(300) : chance(3) ? chance(TEXT_MAX + 1) : TEXT_MAX);
        } else {
            add_record(d, TLS_HANDSHAKE, (const uint8_t[4]){0}, 4);  // asks for a new handshake
            d->asked |= !d->changed;
        }
    }
    d->goodbye = chance(2);
    if (d->goodbye)
        add_record(d, TLS_ALERT, (const uint8_t[]){1, TLS_CLOSE_NOTIFY}, 2);
}

static void segment(side_t *d, uint32_t n) {  // as data_in() in tcp.c
    const uint8_t *from = d->wire + d->sent;
    tip_piece_t *last = tip_last(d->s);
    if (last && last->room >= n) {
        memcpy(tip_piece_data(last) + last->bytes, from, n);
        last->bytes += n;
        last->room -= n;
    } else if (tip_may_hold(d->s, d->s->rcv_nxt)) {
        uint8_t *p = packet_new(), *data = p + BEFORE + HEADERS;
        MUST(p);
        memcpy(data, from, n);
        tip_in_t in = {.frame = p + BEFORE, .packet = p, .data = data, .bytes = n, .room = PACKET - BEFORE - HEADERS - n};
        tip_join(d->s, tip_keep(d->s, &in));
    } else
        return;
    d->sent += n;
}

static void look(side_t *d) {  // as list_text() in tight.c
    while (d->next - d->first < NET_RX_PLACES) {
        uint8_t *text;
        uint32_t n;
        tls_took_t took = tls_take(d->tls, d->s, d->next, &text, &n);
        if (took == TLS_NOTHING)
            return;
        if (took == TLS_RECORD)
            continue;
        MUST(n && d->shown + n <= d->good);
        d->places[d->next++ % NET_RX_PLACES] = (typeof(d->places[0])){text, d->shown, n};
        d->shown += n;
    }
}

static void pico_reads(side_t *d) {
    if (d->first != d->next) {
        uint32_t i = d->first++ % NET_RX_PLACES;
        MUST(!memcmp(d->places[i].at, d->text + d->places[i].text, d->places[i].bytes));
        tls_read(d->tls, d->s, i);
    }
    if (d->first == d->next)  // also records without text
        tls_read_all(d->tls, d->s);
}

static bool over(const side_t *d) {
    return d->shown == d->good && (d->closed || (d->sent == d->wired && !d->s->held));
}

static void test(void) {
    for (side_t *d = sides; d < sides + CONNECTIONS; d++)
        begin(d);
    uint32_t mss = chance(3) ? 1460 : 1 + chance(700);
    for (uint32_t steps = 0; !over(&sides[0]) || !over(&sides[1]); steps++) {
        MUST(steps < 1000000);
        side_t *d = &sides[chance(CONNECTIONS)];
        if (d->closed)
            continue;
        switch (chance(3)) {
        case 0:
            if (d->sent != d->wired)
                segment(d, least(d->wired - d->sent, chance(2) ? mss : 1 + chance(mss)));
            break;
        case 1: look(d); break;
        default: pico_reads(d);
        }
        if (tls_error(d->tls) && d->first == d->next) {  // the program closes it, and the other one can have the blocks
            tip_forget(d->s);
            d->closed = true;
        }
        if (d->s->inserted) {  // our answer: no new handshake
            MUST(d->asked);
            tip_sent_bytes(d->s, d->s->inserted);
        }
    }
    for (side_t *d = sides; d < sides + CONNECTIONS; d++) {
        MUST(tls_peer_goodbye(d->tls) == (d->goodbye && !d->changed) && d->closed == d->changed);
        shown += d->shown;
        changed += d->changed;
        tls_close(d->tls);
        tip_forget(d->s);
    }
    MUST(tip.free == TIP_BLOCKS);
}

int main(int n, char **a) {
    state = strtoul(a[2], NULL, 0) * 2654435761u | 1;
    tip_start();
    for (uint32_t i = strtoul(a[1], NULL, 0); i; i--)
        test();
    printf("%u bytes, %u records changed\n", shown, changed);
}
