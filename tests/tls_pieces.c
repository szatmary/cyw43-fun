// SPDX-License-Identifier: MIT
// Received records with CYW_NET_TIGHT, for tests/tls_native.py: tls_pieces rounds seed. The records of CONNECTIONS connections
// come in segments of any size, and the Pico gets places in them from firmware/sockets/tls_tight.c. It must get the right text
// in the right order, nothing of a record that somebody has changed or of what follows it, and the text must stay where it
// is until the Pico has read it. At the end all blocks are free. With TIP_RECORD there is memory for records of 16 KB: for one
// that all have to share if there are few blocks, or for one each.
#include "../firmware/sockets/tls_tight.c"
#include "tcpip/packets.h"

#ifndef CONNECTIONS
#define CONNECTIONS 2
#endif
#ifndef SETS
#define SETS 1  // what tip_records() has to say with the blocks of this build
#endif
enum { HEADERS = 54, MOST_BYTES = 12 * (TEXT_MAX + 1) };
_Static_assert(CONNECTIONS >= 2 && CONNECTIONS < CYW_NET_SOCKETS, "");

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
    static uint8_t record[TLS_BEFORE + TEXT_MAX + 1 + TLS_AFTER];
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

static void begin(side_t *d) {  // a connection after its handshake
    memset(d, 0, sizeof *d);
    d->s = &tip.sockets[d - sides];
    d->s->state = TIP_OPEN;
    d->tls = tls_open(d - sides, (const char[CYW_NET_NAME]){"server"}, 1);
    d->keys = (tls_keys_t){.aes_bytes = (const uint8_t[]){0, 16, 32}[chance(3)]};
    for (uint32_t i = 0; i < sizeof d->keys.key; i++)
        d->keys.key[i] = chance(256);
    for (uint32_t i = 0; i < sizeof d->keys.iv; i++)
        d->keys.iv[i] = chance(256);
    d->tls->reader.keys = d->tls->writer = d->keys;
    d->tls->writer.key[0] ^= 1;
    d->tls->stage = READY;
}

static void add_records(side_t *d) {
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

static void packet(tip_socket_t *s, const uint8_t *from, uint32_t n) {
    uint8_t *p = packet_new(), *data = p + BEFORE + HEADERS;
    MUST(p);
    memcpy(data, from, n);
    tip_in_t in = {.frame = p + BEFORE, .packet = p, .data = data, .bytes = n, .room = PACKET - BEFORE - HEADERS - n};
    tip_join(s, tip_keep(s, &in));
}

static void segment(side_t *d, uint32_t n) {  // as data_in() in tcp.c
    const uint8_t *from = d->wire + d->sent;
    tip_piece_t *last = tip_last(d->s);
    if (last && last->room >= n) {
        memcpy(tip_piece_data(last) + last->bytes, from, n);
        last->bytes += n;
        last->room -= n;
    } else if (tip_may_hold(d->s, d->s->rcv_nxt)) {
        packet(d->s, from, n);
    } else
        return;
    d->s->rcv_nxt += n;
#if TIP_RECORD
    d->s->new_at = tip.now;
#endif
    d->sent += n;
}

static void look(side_t *d) {  // as list_text() in tight.c
    while (d->next - d->first < NET_RX_PLACES) {
        uint8_t *text;
        uint32_t n;
        uint32_t before = d->tls->in;
        tls_took_t took = tls_take(d->tls, d->s, d->next, &text, &n);
        MUST(d->tls->in - before <= TIP_BLOCK_BYTES);  // others have to get their turn in a long record
        if (took == TLS_NOTHING)
            return;
        if (took == TLS_PACKET)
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

static bool all_over(void) {
    for (const side_t *d = sides; d < sides + CONNECTIONS; d++)
        if (!over(d))
            return false;
    return true;
}

static void end(void) {
    for (side_t *d = sides; d < sides + CONNECTIONS; d++) {
        tls_close(d->tls);
        tip_forget(d->s);
    }
    MUST(tip.free == TIP_BLOCKS);
}

static void random_records(void) {
    for (side_t *d = sides; d < sides + CONNECTIONS; d++) {
        begin(d);
        add_records(d);
    }
    uint32_t mss = chance(3) ? TIP_MSS : 30 + chance(700);
    for (uint32_t steps = 0; !all_over(); steps++) {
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
    }
    end();
}

#if TIP_RECORD
static void come(side_t *d, uint32_t bytes) {  // as much of it as there is memory for
    for (uint32_t end = least(d->sent + bytes, d->wired), before; d->sent < end;) {
        before = d->sent;
        look(d);  // it may ask for memory
        segment(d, least(end - d->sent, TIP_MSS));
        look(d);
        if (d->sent == before)
            return;
    }
}

static bool pass(uint32_t ms) {  // true = somebody starves. Never the first one
    bool starves = false;
    for (; ms; ms--) {
        tip.now++;
        for (side_t *d = sides; d < sides + CONNECTIONS; d++)
            look(d);
        MUST(!tls_starves(sides[0].tls, sides[0].s));
        starves = false;
        for (side_t *d = sides + 1; d < sides + CONNECTIONS; d++)
            starves |= tls_starves(d->tls, d->s);
    }
    return starves;
}

static void read_all(side_t *d) {
    for (uint32_t i = 0; d->s->rx; i++) {
        MUST(i < 100);
        pico_reads(d);
        look(d);
    }
    MUST(d->shown == d->good && d->sent == d->wired);
}

static void long_records(uint32_t each) {
    for (side_t *d = sides; d < sides + CONNECTIONS; d++) {
        begin(d);
        for (uint32_t i = 0; i < each; i++)
            add_text(d, TLS_RECORD_MAX);
    }
}

static void two_long_records(void) {
    long_records(1);
}

// ---- As many records as connections have memory ---------------------------------------------------

// Another socket takes all that is not kept for somebody, and its program does not read
static void rest_is_taken(void) {
    tip_socket_t *other = &tip.sockets[CONNECTIONS];
    while (tip_may_hold(other, 0))
        packet(other, sides[0].wire, 1);
}

static void end_all(void) {
    tip_forget(&tip.sockets[CONNECTIONS]);
    end();
}

// The longest record of every connection is there, and no program reads: nobody waits for anybody
static void all_at_once(void) {
    long_records(1);
    rest_is_taken();
    for (side_t *d = sides; d < sides + CONNECTIONS; d++) {
        come(d, d->wired);
        MUST(d->sent == d->wired && d->shown && !d->s->turn);
    }
    MUST(!pass(60000));
    for (side_t *d = sides; d < sides + CONNECTIONS; d++) {
        MUST(!tls_error(d->tls));
        read_all(d);
    }
    end_all();
}

// Its records come as there is memory for them, and the Pico reads them, until it has so much text
static void read_up_to(side_t *d, uint32_t text) {
    for (uint32_t i = 0; d->shown < text || d->first != d->next; i++) {
        MUST(i < 1000);
        come(d, d->wired);
        look(d);
        pico_reads(d);
    }
}

// The program does not read one connection, or its server stops in the middle of a record: the others go on as if it was
// not there, and it is not ended either, as nobody waits for its memory
static void one_stands_still(bool complete) {
    enum { RECORDS = 6 };
    side_t *still = &sides[chance(CONNECTIONS)];
    long_records(RECORDS);
    rest_is_taken();
    come(still, complete ? still->wired : 5000);
    for (uint32_t i = 0; i < RECORDS; i++)
        for (side_t *d = sides; d < sides + CONNECTIONS; d++) {
            if (d == still)
                continue;
            read_up_to(d, (i + 1) * TLS_RECORD_MAX);
            MUST(!pass(STARVES_MS + 1));
        }
    MUST(!pass(60000) && !tls_error(still->tls));
    read_up_to(still, still->good);
    end_all();
}

// ---- One record for all ---------------------------------------------------------------------------

// A server stops in the middle of its record. That only matters when somebody else waits for the memory
static void server_stops(void) {
    side_t *a = &sides[0], *b = &sides[1];
    two_long_records();
    come(a, 5000);
    pass(60000);
    come(b, b->wired);
    MUST(b->sent < b->wired && !pass(5000 - 1) && !tls_error(a->tls));
    pass(1);
    MUST(tls_error(a->tls) == NET_E_TIMEOUT && !a->shown && !tls_error(b->tls));
    tip_expect_over(a->s);  // as tcp.c does at the end of a connection
    tls_read_all(a->tls, a->s);
    come(b, b->wired);
    read_all(b);
    end();
}

// The program closes a connection in the middle of a record
static void program_closes(void) {
    side_t *a = &sides[0], *b = &sides[1];
    two_long_records();
    come(a, 5000);
    come(b, b->wired);
    MUST(b->sent < b->wired && tls_goodbye(a->tls, a->s));
    come(b, b->wired);
    read_all(b);
    end();
}

// The record is complete, but the program does not read it. Nothing may get lost, and who waits for the other one is told
static void program_does_not_read(void) {
    side_t *a = &sides[0], *b = &sides[1];
    two_long_records();
    come(a, a->wired);
    come(b, b->wired);
    MUST(a->shown && b->sent < b->wired && !pass(STARVES_MS) && pass(60000));
    MUST(!tls_error(a->tls) && !tls_error(b->tls));
    read_all(a);
    come(b, b->wired);
    MUST(!pass(1));
    read_all(b);
    end();
}

// The rest of a record that waits for memory fits into the share. Then its connection must not keep its place in the line
static void complete_without_memory(void) {
    side_t *a = &sides[0], *b = &sides[1];
    tip_socket_t *other = &tip.sockets[CONNECTIONS];
    two_long_records();
    come(a, 5000);
    while (tip_may_hold(other, 0))  // another socket has all that is not guaranteed
        packet(other, a->wire, 1);
    tls_close(b->tls);
    begin(b);
    add_text(b, 2000);
    come(b, 1000);
    MUST(b->s->turn);
    come(b, b->wired);
    MUST(!b->s->turn && b->shown == b->good);
    read_all(b);
    come(a, a->wired);
    read_all(a);
    tip_forget(other);
    end();
}
#endif

int main(int n, char **a) {
    state = strtoul(a[2], NULL, 0) * 2654435761u | 1;
    tip_start(pool, TIP_BLOCKS);
#if TIP_RECORD
    MUST(tip_records() == SETS);
    if (SETS >= CONNECTIONS) {
        all_at_once();
        for (uint32_t i = 0; i < 20; i++)
            one_stands_still(i & 1);
    } else if (CONNECTIONS == 2) {
        server_stops();
        program_closes();
        program_does_not_read();
        complete_without_memory();
    }
#endif
    for (uint32_t i = strtoul(a[1], NULL, 0); i; i--)
        random_records();
    printf("%u bytes, %u records changed\n", shown, changed);
}
