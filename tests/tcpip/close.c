// How firmware/sockets/tight.c ends connections, also when the Pico writes nonsense. TLS itself is only imagined here: one connection at a time may
// have it, and its goodbye is 31 bytes.
#include "../../firmware/sockets/tight.c"
#include "frames.h"

enum { GOODBYE = 31, TLS_PLACES = 1 };

struct net_tls {
    bool used;
} tls_places[TLS_PLACES];
bool work_seeded = true;

net_tls_t *tls_open(const char *name, uint32_t trust) {
    if (tls_places[0].used)
        return NULL;
    tls_places[0].used = true;
    return tls_places;
}
void tls_close(net_tls_t *l) { l->used = false; }
int tls_shake(net_tls_t *l, tip_socket_t *s) { return 1; }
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

bool clock_set(uint32_t now) { return true; }
bool key_round(void) { return false; }
uint32_t cyw_stack_left(void) { return 0; }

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
    sents = 0;
    return i;
}

static void plain(const got_t *syn, uint32_t flags, uint32_t at, uint32_t acked, uint32_t bytes) {
    send_segment((seg_t){.from_port = 443, .to_port = syn->from_port, .seq = their_seq + 1 + at, .ack = syn->seq + 1 + acked,
                         .flags = A | flags, .window = 60000, .bytes = bytes});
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
}

int main(void) {
    net_setup_t setup = {0};
    memcpy(setup.mac, our_mac, 6);
    chip_begin(&setup);
    chip_link(true, &by_hand);
    next_connection();
    data_after_goodbye();
    silent_peer();
    unread();
    wrong_counts();
    puts("ok");
}
