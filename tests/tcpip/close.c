// How firmware/sockets/tight.c ends connections, also when the Pico writes nonsense, keeps them alive, makes them again, and
// gives their sockets to others. TLS itself is only imagined here: one connection at a time may have it, and its goodbye is
// 31 bytes.
#include "../../firmware/sockets/tight.c"
#include "frames.h"

enum { GOODBYE = 31, TLS_PLACES = 1 };

struct net_tls {
    bool used;
} tls_places[TLS_PLACES];
bool work_seeded = true;

void tls_asks(net_tls_t *l, uint32_t socket, bool on) {}
net_tls_t *tls_open(const char *name, uint32_t trust) {
    if (tls_places[0].used)
        return NULL;
    tls_places[0].used = true;
    return tls_places;
}
void tls_close(net_tls_t *l) { l->used = false; }
void tls_again(net_tls_t *l) {}
bool tls_ping(net_tls_t *l, tip_socket_t *s, uint16_t text) { return tip_insert(s, &text, sizeof text); }
static int shake_result = 1;
int tls_shake(net_tls_t *l, tip_socket_t *s) { return shake_result; }
bool tls_busy(const net_tls_t *l) { return false; }
uint32_t tls_head(const net_tls_t *l) { return 13; }
tls_took_t tls_take(net_tls_t *l, tip_socket_t *s, uint32_t place, uint8_t **text, uint32_t *bytes) { return TLS_NOTHING; }
void tls_read(net_tls_t *l, tip_socket_t *s, uint32_t place) {}
void tls_read_all(net_tls_t *l, tip_socket_t *s) {}
int tls_error(const net_tls_t *l) { return 0; }
bool tls_starves(net_tls_t *l, const tip_socket_t *s) { return false; }
bool tls_peer_goodbye(const net_tls_t *l) { return false; }
uint32_t tls_written(net_tls_t *l, tip_socket_t *s, uint32_t bytes) { return 0; }
bool tls_goodbye(net_tls_t *l, tip_socket_t *s) { return tip_insert(s, (uint8_t[GOODBYE]){21}, GOODBYE); }

uint32_t clock_set_exact(uint32_t seconds, uint32_t ms, uint32_t wrong_ms) { return 3600000; }
bool clock_read(net_clock_t *c) { return false; }
bool key_round(void) { return false; }
uint32_t cyw_stack_left(void) { return 0; }
void *cyw_rest(uint32_t *bytes) {
    static tip_block_t rest[32];
    *bytes = sizeof rest;
    return rest;
}

// ---- The link ------------------------------------------------------------------------------------

static uint8_t out[1514];

void link_round(void) {}
bool link_idle(void) { return true; }
bool link_back(uint8_t *frame, uint32_t bytes) { return false; }
uint8_t *link_frame(uint32_t bytes) {
    sent[sents].bytes = bytes;
    return out;
}
bool link_send(void) {
    memcpy(sent[sents].data, out, sent[sents].bytes);
    sents++;
    return true;
}

static void pass(uint32_t ms) {
    for (; ms; ms--, now_ms++) {
        cyw_loop();
        invariants();
    }
}

static void receive(const uint8_t *bytes, uint32_t n) {
    uint8_t *p = tip_block_take();
    memcpy(p + 6, bytes, n);
    if (!net_input(p + 6, n, 0, p))
        tip_block_give(p);
    pass(2);
}

// ---- Tests ---------------------------------------------------------------------------------------

static const net_address_t by_hand = {US, MASK, GATEWAY, GATEWAY};
static uint32_t their_seq = 5000;

static int connect_tls(got_t *syn) {  // as a program does. The other side answers
    int i = chip_open(NET_TCP);
    MUST(i >= 0);
    SAME(chip_tls_name(i, "server", 1), NET_OK);
    sents = 0;
    SAME(chip_connect(i, THEM, 443), NET_OK);
    pass(1);
    send_arp_answer(THEM, their_mac);
    *syn = segment(-1);
    SAME(syn->flags, S);
    send_segment((seg_t){.from_port = 443, .to_port = syn->from_port, .seq = their_seq, .ack = syn->seq + 1, .flags = S | A,
                         .window = 60000, .options = (const uint8_t *)"\2\4\5\xb4"});
    SAME(status[i].state, NET_CONNECTED);
    return i;
}

static void answer(const got_t *syn, uint32_t flags, uint32_t at, uint32_t bytes) {
    send_segment((seg_t){.from_port = 443, .to_port = syn->from_port, .seq = their_seq + 1 + at,
                         .ack = syn->seq + 1 + GOODBYE + 1, .flags = A | flags, .window = 60000, .bytes = bytes});
}

// The next connection can have TLS while the last one still waits for the end of the other side
static void next_connection(void) {
    got_t first, second;
    int i = connect_tls(&first);
    SAME(chip_close(i), NET_OK);
    pass(1);
    SAME(segment(-1).bytes, GOODBYE);
    MUST(segment(-1).flags & F);
    int k = connect_tls(&second);
    MUST(k != i);
    SAME(status[i].state, NET_CLOSING);
    answer(&first, 0, 0, GOODBYE);
    answer(&first, F, GOODBYE, 0);
    SAME(status[i].state, NET_FREE);
    SAME(status[k].state, NET_CONNECTED);
    MUST(tls_places[0].used);
    SAME(chip_close(k), NET_OK);
    pass(1);
    answer(&second, F, 0, GOODBYE);
    SAME(status[k].state, NET_FREE);
    SAME(tip.held, 0);
}

// Data after our goodbye is for nobody: a reset says that
static void data_after_goodbye(void) {
    got_t syn;
    int i = connect_tls(&syn);
    SAME(chip_close(i), NET_OK);
    pass(1);
    answer(&syn, 0, 0, 1000);
    pass(2);
    MUST(segment(-1).flags & R);
    SAME(status[i].state, NET_FREE);
    SAME(tip.held, 0);
}

// The errno of the program goes through to the Pico as it is, also the largest that it can give
static void refused_by_the_program(void) {
    for (int refusal = 1; refusal <= 4095; refusal += 4094) {
        int i = chip_open(NET_TCP);
        MUST(i >= 0);
        SAME(chip_tls_name(i, "server", 1), NET_OK);
        sents = 0;
        SAME(chip_connect(i, THEM, 443), NET_OK);
        pass(1);
        send_arp_answer(THEM, their_mac);
        got_t syn = segment(-1);
        shake_result = NET_E_ERRNO - refusal;
        send_segment((seg_t){.from_port = 443, .to_port = syn.from_port, .seq = their_seq, .ack = syn.seq + 1, .flags = S | A,
                             .window = 60000});
        pass(2);
        SAME(status[i].error, NET_E_ERRNO - refusal);
        shake_result = 1;
        SAME(chip_close(i), NET_OK);
        pass(2);
    }
}

static void silent_peer(void) {
    got_t syn;
    int i = connect_tls(&syn);
    SAME(chip_close(i), NET_OK);
    pass(1);
    answer(&syn, 0, 0, 0);
    pass(LINGER_MS - 10);
    SAME(status[i].state, NET_CLOSING);
    pass(20);
    SAME(status[i].state, NET_FREE);
}

static int connect_plain(got_t *syn) {
    int i = chip_open(NET_TCP);
    SAME(chip_connect(i, THEM, 443), NET_OK);
    pass(1);
    *syn = segment(-1);
    send_segment((seg_t){.from_port = 443, .to_port = syn->from_port, .seq = their_seq, .ack = syn->seq + 1, .flags = S | A,
                         .window = 60000});
    SAME(status[i].state, NET_CONNECTED);
    control[i].whole = control[i].tx_in;
    sents = 0;
    return i;
}

static void plain(const got_t *syn, uint32_t flags, uint32_t at, uint32_t acked, uint32_t bytes) {
    send_segment((seg_t){.from_port = 443, .to_port = syn->from_port, .seq = their_seq + 1 + at, .ack = syn->seq + 1 + acked,
                         .flags = A | flags, .window = 60000, .bytes = bytes});
}

static void pings(void) {
    got_t syn;
    int i = connect_plain(&syn);
    SAME(chip_ping(i, 1000, 500, 0x00c0), NET_OK);
    pass(990);
    SAME(segments(), 0);
    pass(20);
    SAME(segments(), 1);
    SAME(segment(0).bytes, 2);
    plain(&syn, 0, 0, 2, 2);
    sents = 0;
    control[i].rx_out = status[i].rx_in;
    control[i].whole--;  // the Pico is in the middle of a packet
    pass(1100);
    for (uint32_t k = 0; k < segments(); k++)
        SAME(segment(k).bytes, 0);
    control[i].whole++;
    pass(2);
    SAME(segment(-1).bytes, 2);
    plain(&syn, 0, 2, 4, 0);  // that the bytes have arrived is not enough
    pass(600);
    SAME(status[i].state, NET_ENDED);
    SAME(status[i].error, NET_E_TIMEOUT);
    SAME(chip_again(i, THEM, 444), NET_OK);
    pass(1);
    SAME(status[i].state, NET_CONNECTS);
    SAME(segment(-1).flags, S);
    SAME(segment(-1).to_port, 444);
    SAME(status[i].rx_in, control[i].rx_out);
    SAME(chip_close(i), NET_OK);
    SAME(tip.held, 0);
}

// The broker still sends when the Pico has closed: no reset, or our last words could get lost
static void close_with_answers(void) {
    got_t syn;
    int i = connect_plain(&syn);
    SAME(chip_ping(i, 1000, 500, 0x00c0), NET_OK);
    plain(&syn, 0, 0, 0, 100);  // not read
    SAME(chip_close(i), NET_OK);
    plain(&syn, 0, 100, 0, 1000);
    plain(&syn, 0, 1100, 1, 1000);
    pass(200);  // for the late acknowledgement
    for (uint32_t k = 0; k < segments(); k++)
        MUST(!(segment(k).flags & R));
    SAME(segment(-1).ack, their_seq + 2101);
    plain(&syn, F, 2100, 1, 0);
    SAME(status[i].state, NET_FREE);
    SAME(tip.held, 0);
}

// Data that nobody reads: a reset, and the place for TLS is free in the same call
static void unread(void) {
    got_t syn;
    int i = connect_tls(&syn);
    plain(&syn, 0, 0, 0, 100);
    SAME(chip_close(i), NET_OK);
    MUST(segment(-1).flags & R);
    SAME(status[i].state, NET_FREE);
    MUST(!tls_places[0].used);
}

static void wrong(int i) {
    pass(2);
    SAME(status[i].state, NET_ENDED);
    SAME(status[i].error, NET_E_ARGUMENT);
    control[i].rx_out = status[i].rx_in;
    SAME(chip_close(i), NET_OK);
    SAME(status[i].state, NET_FREE);
    SAME(tip.held, 0);
    SAME(tip.out, 0);
}

static int udp_says(uint32_t bytes, uint32_t count) {
    int i = chip_open(NET_UDP);
    control[i].tx_wanted = control[i].tx_in + 64;
    pass(1);
    *(net_datagram_t *)tip.sockets[i].tx->data = (net_datagram_t){THEM, 7, bytes};
    control[i].tx_in += count;
    return i;
}

// What the Pico says about its data cannot be: this socket ends, and the chip goes on
static void wrong_counts(void) {
    got_t syn;
    SAME(chip_open(NET_UDP + NET_TCP + 1), NET_E_UNSUPPORTED);
    int i = connect_plain(&syn);
    control[i].tx_in = status[i].tx_out + 1;
    wrong(i);
    MUST(segment(-1).flags & R);
    i = connect_plain(&syn);
    control[i].rx_out = status[i].rx_in + 1;
    wrong(i);
    i = connect_tls(&syn);
    control[i].tx_in++;  // the one of this test says 0 to every record
    wrong(i);
    wrong(udp_says(1473, 64));
    wrong(udp_says(57, 64));
    wrong(udp_says(0, 7));
    static char longest[CYW_NET_NAME];  // and a name without an end
    for (uint32_t i = 0; i < sizeof longest; i++)
        longest[i] = i % 9 ? 'a' : 'b' + i % 2;
    for (uint32_t i = 5; i < sizeof longest - 1; i += 9)
        longest[i] = '.';
    SAME(chip_resolve(longest), NET_OK);
    SAME(name.state, NAME_UNKNOWN);
}

static void client(uint32_t k, uint32_t flags, uint32_t seq, uint32_t ack, uint32_t bytes) {
    send_segment((seg_t){.from_port = 6000 + k, .to_port = 80, .seq = seq, .ack = ack, .flags = flags, .window = 60000,
                         .bytes = bytes});
}

static uint32_t connects(uint32_t k) {  // gives the next number of ours
    client(k, S, 100, 0, 0);
    uint32_t next = segment(-1).seq + 1;
    client(k, A, 101, next, 0);
    return next;
}

static int socket_of(uint32_t k) {
    for (int i = 0; i < CYW_NET_SOCKETS; i++)
        if (status[i].state == NET_CONNECTED && status[i].remote_port == 6000 + k)
            return i;
    return -1;
}

static void adopt(int i) {  // as http.c does for a connection that waits for a request
    control[i].rx_out = status[i].rx_start;
    SAME(chip_take(i), NET_OK);
    control[i].spare = 1;
}

// More clients than sockets, and each stays connected after its answer
static void more_clients(void) {
    enum { ROOM = CYW_NET_SOCKETS - 1 };
    uint32_t next[ROOM + 2];
    int l = chip_open(NET_TCP);
    SAME(chip_bind(l, 0, 80), NET_OK);
    SAME(chip_listen(l, ROOM), NET_OK);
    for (uint32_t k = 0; k < ROOM; k++) {
        next[k] = connects(k);
        adopt(socket_of(k));
    }
    pass(SERVED_MS + 100);
    next[ROOM] = connects(ROOM);  // nobody has asked for anything yet, so nobody goes
    SAME(segment(-1).window, 0);
    SAME(socket_of(ROOM), -1);
    SAME(status[l].lost, 1);
    client(3, A, 101, next[3], 50);  // one asks, and its answer is read
    int i = socket_of(3);
    control[i].rx_out = status[i].rx_in;
    pass(SERVED_MS + 100);
    SAME(socket_of(3), -1);  // it had its turn
    SAME(socket_of(ROOM), i);
    SAME(status[l].lost, 0);
    adopt(i);  // the chip has not seen that `spare` was 0 meanwhile
    connects(ROOM + 1);
    pass(SERVED_MS);
    SAME(socket_of(ROOM), i);  // it got the socket just now
    for (i = 0; i < CYW_NET_SOCKETS; i++) {
        control[i].spare = 0;
        chip_close(i);
    }
    pass(LINGER_MS + 100);
    SAME(tip.held, 0);
}

// Connected for long and not a byte from them: when others need the sockets they go without a reset, and the request still counts.
// It may only be late, as the first one got lost
static void silent_clients(void) {
    enum { ROOM = CYW_NET_SOCKETS - 1 };
    uint32_t next[ROOM + 2];
    int l = chip_open(NET_TCP);
    SAME(chip_bind(l, 0, 80), NET_OK);
    SAME(chip_listen(l, ROOM), NET_OK);
    for (uint32_t k = 0; k < ROOM; k++) {
        next[k] = connects(k);
        adopt(socket_of(k));
        pass(1);
    }
    pass(YOUNG_MS);
    forget_sent();
    next[ROOM] = connects(ROOM);
    next[ROOM + 1] = connects(ROOM + 1);
    for (uint32_t i = 0; i < segments(); i++)
        SAME(segment(i).flags & R, 0);
    SAME(socket_of(0), -1);
    SAME(socket_of(1), -1);
    SAME(status[l].lost, 0);  // they ask for nothing, so nobody has to hurry for them
    int first = socket_of(ROOM), second = socket_of(ROOM + 1);
    adopt(first);
    adopt(second);
    for (uint32_t k = 2; k < ROOM; k++) {  // all others have a request, which nobody has read yet
        client(k, A, 101, next[k], 50);
        control[socket_of(k)].spare = 0;
    }
    client(0, A, 101, next[0], 50);
    SAME(segment(-1).flags, A);
    SAME(segment(-1).window, 0);
    SAME(segment(-1).ack, 151);  // it is kept, so nobody has to send it again
    SAME(status[l].lost, 1);
    client(ROOM, R, 101, next[ROOM], 0);
    control[first].spare = 0;
    chip_close(first);
    pass(2);
    SAME(segment(-1).to_port, 6000);
    SAME(segment(-1).window > 0, true);
    SAME(status[socket_of(0)].rx_in - status[socket_of(0)].rx_start, 50);
    client(ROOM + 1, R, 101, next[ROOM + 1], 0);
    control[second].spare = 0;
    chip_close(second);
    pass(1);
    client(1, A, 101, next[1], 50);  // with a free socket it is taken at once
    SAME(status[socket_of(1)].rx_in - status[socket_of(1)].rx_start, 50);
    for (int i = 0; i < CYW_NET_SOCKETS; i++) {
        control[i].spare = 0;
        chip_close(i);
    }
    pass(LINGER_MS + 100);
}

// Who never asks for anything has its socket until somebody else wants it, then a place in the line for a minute, and then a reset
static void silent_for_ever(void) {
    enum { ROOM = CYW_NET_SOCKETS - 1 };
    int l = chip_open(NET_TCP);
    SAME(chip_bind(l, 0, 80), NET_OK);
    SAME(chip_listen(l, ROOM), NET_OK);
    for (uint32_t k = 0; k < ROOM; k++) {
        connects(k);
        adopt(socket_of(k));
        pass(1);
    }
    pass(YOUNG_MS);
    uint32_t next = connects(ROOM);
    SAME(socket_of(0), -1);
    int i = socket_of(ROOM);
    client(ROOM, R, 101, next, 0);
    chip_close(i);
    forget_sent();
    pass(59000);
    SAME(socket_of(0), -1);  // a free socket is not for who asks for nothing
    SAME(segments(), 0);
    pass(2000);
    SAME(segments(), 1);
    SAME(segment(0).to_port, 6000);
    SAME(segment(0).flags & R, R);
    for (i = 0; i < CYW_NET_SOCKETS; i++) {
        control[i].spare = 0;
        chip_close(i);
    }
    pass(LINGER_MS + 100);
}

// The same port asks for a new connection while the request of its last one still waits for a socket: that memory must come back
static void asks_again(void) {
    enum { ROOM = CYW_NET_SOCKETS - 1 };
    uint32_t next[ROOM + 1];
    int l = chip_open(NET_TCP);
    SAME(chip_bind(l, 0, 80), NET_OK);
    SAME(chip_listen(l, ROOM), NET_OK);
    for (uint32_t k = 0; k < ROOM; k++) {
        next[k] = connects(k);
        adopt(socket_of(k));
        pass(1);
    }
    pass(YOUNG_MS);
    next[ROOM] = connects(ROOM);  // the first one goes back to the line
    adopt(socket_of(ROOM));
    for (uint32_t k = 1; k <= ROOM; k++) {
        client(k, A, 101, next[k], 50);
        control[socket_of(k)].spare = 0;
    }
    uint32_t before = tip.held;
    client(0, A, 101, next[0], 50);
    SAME(tip.held, before + 1);
    client(0, S, 90000, 0, 0);
    SAME(tip.held, before);
    for (int i = 0; i < CYW_NET_SOCKETS; i++) {
        control[i].spare = 0;
        chip_close(i);
    }
    pass(LINGER_MS + 100);
}

// A client with a place in the line gets no more time there by the same request again, or it could keep a block for ever
static void asks_the_same(void) {
    enum { ROOM = CYW_NET_SOCKETS - 1 };
    int l = chip_open(NET_TCP);
    SAME(chip_bind(l, 0, 80), NET_OK);
    SAME(chip_listen(l, ROOM), NET_OK);
    for (uint32_t k = 0; k < ROOM; k++) {
        uint32_t next = connects(k);
        adopt(socket_of(k));
        client(k, A, 101, next, 50);
        control[socket_of(k)].spare = 0;
    }
    pass(300);  // their data is acknowledged, so the next segment of ours is the answer to this one
    connects(ROOM);
    SAME(status[l].lost, 1);
    forget_sent();
    for (int i = 0; i < 5; i++) {
        pass(10000);
        client(ROOM, S, 100, 0, 0);
        SAME(segment(-1).flags, S | A);
    }
    forget_sent();
    pass(11000);
    SAME(segment(-1).flags & R, R);
    SAME(segment(-1).to_port, 6000 + ROOM);
    for (int i = 0; i < CYW_NET_SOCKETS; i++) {
        control[i].spare = 0;
        chip_close(i);
    }
    pass(LINGER_MS + 100);
}

int main(void) {
    net_setup_t setup = {0};
    memcpy(setup.mac, our_mac, 6);
    chip_begin(&setup);
    chip_link(true, &by_hand);
    next_connection();
    data_after_goodbye();
    refused_by_the_program();
    silent_peer();
    pings();
    close_with_answers();
    unread();
    wrong_counts();
    more_clients();
    silent_clients();
    silent_for_ever();
    asks_again();
    asks_the_same();
    puts("ok");
}
