// SPDX-License-Identifier: MIT
// A small TCP/IP for the Wi-Fi chip, in place of lwIP. No heap, no callbacks into the protocols above: they look at
// their socket in every round of the main loop. All of it runs in the main loop, nothing in an interrupt.
//   ip.c    Ethernet, ARP, IPv4, ICMP echo both ways, UDP
//   tcp.c   TCP
//   dhcp.c  asks for an address
//   dns.c   asks for the address of a name
//   time.c  asks for the time of day
//   pool.c  who gets how much of the shared memory
// Received data stays in the packet in which it came. docs/tcpip.md has the design, and where this differs from the RFCs.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifndef TIP_SOCKETS
#define TIP_SOCKETS   8
#endif
#ifndef TIP_NETS
#define TIP_NETS      1     // 2 with an access point next to the station
#endif
#ifndef TIP_LENT            // 0 = the radio receives into our blocks. Else its packets are lent to us, and so many of them may
#define TIP_LENT      0     // wait for their reader, of all sockets together
#endif
#ifndef TIP_RADIO
#define TIP_RADIO     (TIP_LENT ? 0 : 4)  // blocks that are always there for frames that come in
#endif
#ifndef TIP_RECORD
#define TIP_RECORD    0     // blocks kept for what has to be there as a whole, see tip_expect(). Not with TIP_LENT
#endif
#ifndef TIP_WINDOW
#define TIP_WINDOW    6     // the most received packets that one connection gets, at most 44
#endif
#ifndef TIP_SENDING
#define TIP_SENDING   16    // the most blocks and parts with data to send that one socket gets
#endif
#ifndef TIP_HALF_OPEN
#define TIP_HALF_OPEN 32    // requests for connections that we remember, also while they wait for a socket
#endif
#ifndef TIP_WAITS
#define TIP_WAITS     12    // connections that are over, see tip_wait_t
#endif
#ifndef TIP_ARP
#define TIP_ARP       8
#endif
#ifndef TIP_ANSWERS_WAIT
#define TIP_ANSWERS_WAIT 10  // answers to pings and ARP that can wait for a place in the radio's queue
#endif
#ifndef TIP_SHARE_PARTS
#define TIP_SHARE_PARTS 1   // of blocks, to send: each socket can always have so many, whatever the others do
#endif
#ifndef TIP_ASKERS
#define TIP_ASKERS    2     // who can ask for a name at the same time: the program, and time.c
#endif

enum {
    TIP_MSS = 1460,
    TIP_HEADERS = 54,         // Ethernet, IP and TCP
    TIP_UDP_HEADERS = 42,
    TIP_DATAGRAM = 1472,
    TIP_INSERT = 32,
    // A block takes one frame with all that the radio has around it. To send, it can be cut into parts
    TIP_BLOCK_BYTES = 1600,
    TIP_PARTS = 3,
    TIP_PART_BYTES = 528,
    TIP_PART = TIP_PART_BYTES - 16,  // for data
    TIP_WHOLE = TIP_PARTS * TIP_PART_BYTES - 16,
    TIP_RECORD_MOST = 16384 + 5 + 8 + 16,  // of TLS
    // Each socket can always have so many packets, whatever the others do
    TIP_SHARE_SENDING = (TIP_SOCKETS * TIP_SHARE_PARTS + TIP_PARTS - 1) / TIP_PARTS,  // blocks for the shares of all
    TIP_SHARE_PACKETS = !TIP_LENT || TIP_LENT >= 3 * TIP_SOCKETS ? 2 : 1,
    TIP_ALONE = 4,  // blocks with which a socket gets room for 4 KB or a whole datagram to send while the others take nothing
    // The fewest blocks for tip_start(): all shares, and these
    TIP_BLOCKS_LEAST = TIP_RADIO + TIP_SHARE_SENDING + TIP_RECORD + (TIP_LENT ? 0 : TIP_SOCKETS * TIP_SHARE_PACKETS) + TIP_ALONE,
};
_Static_assert(!TIP_LENT || TIP_LENT >= TIP_SOCKETS, "there must be a share for each socket");
_Static_assert(TIP_WINDOW >= 2 && TIP_WINDOW <= 44 && TIP_SENDING >= TIP_SHARE_PARTS, "");

// Addresses are in network byte order, ports in that of the host. Differences of sequence numbers and times are signed
typedef struct {
    uint32_t ip, mask, gateway;  // ip 0 = none yet
    uint8_t mac[6];
} tip_net_t;

typedef struct {
    uint32_t ip, to_ip;      // ours, theirs
    uint16_t port, to_port;
    uint8_t net;
} tip_ends_t;

// Received data, in its packet where the headers were
typedef struct tip_piece {
    struct tip_piece *next;
    void *packet;            // or block. NULL = the next piece is in the same one
    union {
        uint32_t seq;        // TCP
        uint32_t ip;         // UDP: where it is from
    };
    uint16_t start;          // from here to the data
    uint16_t bytes, room;    // room: free bytes after the data
    uint16_t port;           // UDP
} tip_piece_t;

static inline uint8_t *tip_piece_data(const tip_piece_t *p) {
    return (uint8_t *)p + p->start;
}

typedef struct {  // a received frame that has become the answer. Nobody sends it again, so it waits if the radio has no place
    uint8_t *frame;
    void *packet;
    uint32_t at;
    uint16_t bytes;
    uint8_t net;
} tip_answer_t;

typedef struct tip_out {  // data to send, in a block or a part of one
    struct tip_out *next;
    uint16_t start, bytes;
    uint16_t size;        // TIP_PART or TIP_WHOLE
    _Alignas(4) uint8_t data[];
} tip_out_t;
typedef union tip_block {
    union tip_block *next;  // while it is free
    _Alignas(16) uint8_t bytes[TIP_BLOCK_BYTES];
} tip_block_t;

typedef struct tip_cut {  // at the end of a block that is cut into parts
    struct tip_cut *next;
    uint8_t used;         // a bit for each part
} tip_cut_t;

typedef enum {
    TIP_FREE,      // after tip_close() also as soon as the connection no longer needs the socket
    TIP_RESERVED,  // in use, but there is no connection yet
    TIP_DATAGRAMS,
    TIP_LISTENS,
    TIP_CONNECTS,  // SYN-SENT
    TIP_ANSWERS,   // SYN-RECEIVED: both sides have asked at once
    TIP_OPEN,      // the rest is in the flags, see below
    TIP_OVER,      // see error. What was received before can still be read
} tip_state_t;

typedef enum { TIP_OK, TIP_REFUSED, TIP_RESET, TIP_TIMEOUT } tip_error_t;

typedef struct {
    tip_ends_t ends;
    uint8_t state, error;
    bool closed : 1;       // tip_close(): nobody reads any more
    bool nodelay : 1;
    bool hurries : 1;      // the same for a while, whatever the program wants: the handshake of TLS
    bool more : 1;         // more data comes soon: a last segment that is not full waits for it
    bool keepalive : 1;
    bool broadcast : 1;    // unused here, for the API
    bool end_wanted : 1;   // our FIN follows after `ready`
    bool end_acked : 1;
    bool end_known : 1;    // their FIN is at end_at
    bool ended : 1;        // and everything before it is there
    bool ack_now : 1;
    bool was_read : 1;     // the window may be larger now
    bool timed : 1;        // timed_seq and timed_at count
    bool recovers : 1;     // a fast retransmission is on its way, up to `recover`
    bool probed : 1;       // the last segment was sent once more, before the timer
    bool counts : 1;       // `timer` counts
    bool first_end : 1;    // we ended before they did: TIME-WAIT is ours
    bool lent : 1;         // somebody knows where the free rest of the blocks is, and will write there
    uint8_t dup_acks, tries;
    uint8_t opens;         // so often it still hears that its window is open now, at ack_at
    // Sending. una <= nxt <= max; una <= ready
    uint32_t una, nxt, max;  // max: the end of everything that was ever sent
    uint32_t ready;          // the end of the data
    uint32_t recover;
    uint32_t wl1, wl2;       // segment of the last window
    uint16_t wnd, wnd_max;
    uint16_t mss;
    uint32_t cwnd, ssthresh;
    uint32_t timed_seq, timed_at;
    uint32_t timer;          // when the timer runs out
    uint32_t stuck_at;       // since then there is no progress
    uint16_t rtt, rtt_var, rto;  // ms; rtt * 8 and rtt_var * 4. rtt 0 = not known
    uint8_t sending;         // how many are in tx
    uint16_t parts;          // what they take, a whole block counts as TIP_PARTS
    uint8_t held;            // packets or blocks with received data
    tip_out_t *tx;
    // From tip_insert(), what is not acknowledged of it. It stands between the bytes of the blocks
    uint32_t insert_at;
    uint8_t inserted, insert[TIP_INSERT];
    // Receiving
    uint32_t rcv_nxt, rcv_adv;  // rcv_adv: end of the window we told them
    uint32_t end_at;
    uint32_t heard_at, data_at, ack_at, challenge_at;  // data_at: also what came again
    bool unused;             // from a client, and no data in either direction yet
    uint16_t unacked;        // bytes since our last ACK
    tip_piece_t *rx;         // to read
    tip_piece_t *later;      // segments after a gap
#if TIP_RECORD
    uint32_t turn, asked_at;     // it waits for memory for a record since then. 0 = it does not
    uint8_t record;              // blocks it may have for one, 0 = none
    bool owns;                   // they are one of the sets that are kept for records
    bool proved;
    uint32_t record_end;
    uint32_t granted_at, new_at;  // new_at: the last new byte
#endif
} tip_socket_t;

typedef struct {  // a request for a connection, until it gets a socket
    tip_ends_t ends;      // to_port 0 = free
    uint8_t mac[6];
    uint8_t tries;
    bool complete;        // we have their answer to ours: it only waits for a socket
    bool closed;          // it was told a closed window, and has to hear when it gets a socket
    bool quiet;           // it had a socket and sent nothing. Until it does it waits for none, see tip_line_up()
    uint16_t mss, window;  // theirs
    uint32_t iss, irs;
    uint32_t at;          // our last answer, or since when it is complete
    tip_piece_t *request; // what a quiet one sent when no socket was free. NULL = nothing
} tip_half_t;

typedef struct {  // what is left of a connection that is over: FIN-WAIT-2 after tip_close(), and TIME-WAIT
    tip_ends_t ends;      // to_port 0 = free
    bool ended;           // false = their FIN has not come yet
    uint32_t nxt, rcv_nxt, at;
} tip_wait_t;

typedef struct {
    uint32_t ip;
    uint8_t mac[6];
    uint8_t net, tries;   // tries: questions without an answer
    bool known;           // there is a mac
    uint32_t at, used;    // the answer or the last question; the last packet to it
} tip_arp_t;

enum { TIP_ECHO_NONE, TIP_ECHO_WAITS, TIP_ECHO_ANSWERED, TIP_ECHO_NO_ANSWER, TIP_ECHO_NO_HOST };
typedef struct {  // a ping of our own, see tip_echo_ask()
    uint32_t ip, token;
    uint32_t until;   // ms: no answer by then is none
    uint32_t at, us;  // when it went out, and how long the answer took
    uint8_t state;    // TIP_ECHO_...
    bool sent;
} tip_echo_t;

typedef struct {
    tip_socket_t sockets[TIP_SOCKETS];
    tip_half_t half[TIP_HALF_OPEN];
    tip_wait_t waits[TIP_WAITS];
    tip_arp_t arp[TIP_ARP];
    tip_net_t nets[TIP_NETS];
    tip_block_t *free_list;
    volatile uint32_t free;   // blocks there. The radio can take them at any time
    uint32_t out, free_parts;  // blocks for sending, and the parts of them that are free
    tip_cut_t *cut;            // blocks that are cut into parts and have a free one
    tip_block_t *blocks;       // all of them, side by side
    uint32_t count, free_least;  // how many, and the fewest that were ever free
    uint32_t now;         // ms, written by the main loop
    uint32_t timeouts, fast;  // segments sent again: by the timer, and because later ones arrived
    uint32_t no_room;         // received packets with data for which there was no memory
    uint32_t answers_lost;    // there was no place for them in time
    tip_answer_t answers[TIP_ANSWERS_WAIT];  // the first one has waited the longest
    uint8_t answers_waiting;
    uint32_t refused;         // resets for clients: no place to wait for a socket, or none for too long. Who asks again gets one more
    uint32_t cookie_at;       // the last one
    bool cookies;             // there can be connections that only know of them
    uint16_t ip_id;
    tip_echo_t echo;
    uint16_t held;
    uint8_t copies;           // of them, in our blocks with TIP_LENT
#if TIP_RECORD
    uint32_t owners;            // how many have blocks that are kept for a record
    uint32_t turns;
#endif
} tip_t;
extern tip_t tip;

// ---- From outside --------------------------------------------------------------------------------

void tip_start(tip_block_t *blocks, uint32_t count);  // the memory for everything that waits. Nothing has to be in it
// In every round of the main loop: write tip.now, then tip_input() for what has arrived, then this, which looks at the
// timers and sends what can be sent
void tip_round(void);
// A frame from the network. True = it is kept. With TIP_LENT tip_packet_free(packet) follows when its data was read,
// else the packet is a block from tip_block_take(). `room` bytes after the frame belong to the packet too. The frame must
// start 2 bytes before a multiple of 4 and is changed
bool tip_input(uint32_t net, uint8_t *frame, uint32_t bytes, uint32_t room, void *packet);
// For the radio, also in an interrupt. There is always one if it has less than TIP_RADIO. NULL = none
void *tip_block_take(void);
void tip_block_give(void *block);  // if tip_input() has not kept it
void tip_address(uint32_t net, uint32_t ip, uint32_t mask, uint32_t gateway);  // ip 0 = the network is gone

// For a free socket. Port 0 = any. reuse: also a port with connections, but not one on which another socket listens
bool tip_reserve(tip_socket_t *s, uint32_t ip, uint16_t port, bool udp, bool reuse);  // false = port in use
void tip_listen(tip_socket_t *s);
bool tip_connect(tip_socket_t *s, uint32_t ip, uint16_t port);  // false = no such address
void tip_end(tip_socket_t *s);     // no more data to send
void tip_close(tip_socket_t *s);   // the same, and nobody reads. What is to be sent still goes out
// Takes the socket from a client that has not sent anything. It keeps its connection, and gets another one when it sends. False =
// that is not possible, and nothing has changed
bool tip_line_up(tip_socket_t *s);
void tip_abort(tip_socket_t *s);   // resets the connection, and frees the socket
void tip_break(tip_socket_t *s);   // resets it, and what was received can still be read: TIP_OVER with TIP_RESET
// The data is in s->rx, with s->rx->bytes at tip_piece_data(). Gives `bytes` of it back
void tip_read(tip_socket_t *s, uint32_t bytes);
void tip_read_datagram(tip_socket_t *s);  // the first one

#if TIP_RECORD
// For a record that nobody may read before all of it is there: `bytes` from the first one in s->rx on, at most
// TIP_RECORD_MOST. True = it will have the memory for it, and the window is open so far. Call it again until then, all get it
// in the order of their first call. It ends when the record was read, or the connection is over.
// Only when everything before the record was read: what is in s->rx moves, and the Pico may have addresses of it
bool tip_expect(tip_socket_t *s, uint32_t bytes);
void tip_proved(tip_socket_t *s);         // the record is complete and may be read
// It has memory, others wait for that, and for 5 s nothing has come or after 20 s the record is not complete: end it
bool tip_stalls(const tip_socket_t *s);
bool tip_starves(const tip_socket_t *s);  // it waits, and only records that the program does not read have the memory
uint32_t tip_records(void);               // so many records always have memory at the same time
#endif

// Data to send: where the next bytes go, and how many fit there. Before, *bytes says how many there are. 0 = not now
uint8_t *tip_space(tip_socket_t *s, uint32_t *bytes);
void tip_written(tip_socket_t *s, uint32_t bytes);  // so many of them are there
// Or one more empty place, before the last one is full: TIP_WHOLE bytes if more than TIP_PART are wanted and there is enough,
// else TIP_PART. NULL = not now. The data goes in this order
uint8_t *tip_grant(tip_socket_t *s, uint32_t wanted, uint32_t *bytes);
bool tip_may_send(const tip_socket_t *s, uint32_t wanted);  // tip_grant() will give room for so many, at most 1472

// The byte `at` bytes behind what tip_written() knows, and how many follow it there: for data that is changed in its place
// before that. Only what was written, or is in granted blocks
uint8_t *tip_ahead(const tip_socket_t *s, uint32_t at, uint32_t *bytes);
// At most TIP_INSERT bytes after all that tip_written() knows, also when somebody else writes into the blocks. They are
// copied. False = the last ones are not acknowledged yet
bool tip_insert(tip_socket_t *s, const void *data, uint32_t bytes);

typedef enum { TIP_SENT, TIP_LATER, TIP_NO_HOST } tip_sent_t;
// The first `bytes` in the blocks of s as one datagram. TIP_LATER: ask again in the next round
tip_sent_t tip_send_datagram(tip_socket_t *s, uint32_t ip, uint16_t port, uint32_t bytes);
// For the protocols in the chip: a frame for a datagram, which tip_datagram_go() sends
uint8_t *tip_datagram_new(const tip_ends_t *e, uint32_t bytes, tip_sent_t *why);
uint8_t *tip_datagram_to(const uint8_t mac[6], uint32_t bytes);  // the same to who has no address yet
bool tip_datagram_go(const tip_ends_t *e, uint32_t bytes, uint32_t ttl);

// Pings this address, one at a time: a new question ends the last one. tip.echo.state says how it went, and tip.echo.us has
// the time from the moment the question went to the radio until its answer was read. The time for asking who has the
// address is not in it, but counts for the limit. TIP_ECHO_NO_HOST: nobody in the network has the address, or we have none
void tip_echo_ask(uint32_t ip, uint32_t limit_ms);

// ---- Services (dhcp.c, dns.c, time.c) ------------------------------------------------------------

typedef struct {
    uint32_t ip, mask, gateway, dns[2];  // 0 = none
    uint32_t time;                       // a server for tip_time_ask()
} tip_lease_t;

// Address of the network 0. The functions with _in get what tip_datagram() has in `in`. True = it was for them
void tip_dhcp_start(const char *name);  // name of this device for the router
void tip_dhcp_stop(void);
void tip_dhcp_round(void);
bool tip_dhcp_in(const tip_ends_t *e, const uint8_t *data, uint32_t bytes);

typedef enum { TIP_NAME_IDLE, TIP_NAME_WAITS, TIP_NAME_FOUND, TIP_NAME_UNKNOWN, TIP_NAME_NO_ANSWER } tip_name_t;
void tip_dns_servers(const uint32_t ip[2]);
// who: below TIP_ASKERS, each has one question: the last one. At most 127 letters, with .local by multicast
void tip_dns_ask(uint32_t who, const char *name);
tip_name_t tip_dns_answer(uint32_t who, uint32_t *ip);
void tip_dns_round(void);
bool tip_dns_in(const tip_ends_t *e, const uint8_t *data, uint32_t bytes);

// SNTP. There is a network: asks now, and then when tip_time_is() says. ip: of a server to ask first, 0 = none. If there is
// none or it does not answer, the one with this name, asked for with tip_dns_ask(1, ...). The name must stay
void tip_time_ask(const char *server, uint32_t ip);
void tip_time_stop(void);
void tip_time_round(void);
bool tip_time_in(const tip_ends_t *e, const uint8_t *data, uint32_t bytes);

// ---- What the platform has -----------------------------------------------------------------------

void tip_leased(const tip_lease_t *lease);  // by tip_dhcp_round() and tip_dhcp_in(). ip 0 = it is not ours any more

// By tip_time_in(): the Unix time now, and the answer was `way_ms` on its way there and back, so that is wrong by half of it
// at most. Returns the ms until the next question, 0 = this answer took too long to be good: another try, as if none had come
uint32_t tip_time_is(uint32_t seconds, uint32_t ms, uint32_t way_ms);
// An answer with the time is on its way, or no longer. A radio that sleeps meanwhile gets it only with the next beacon, up to
// 100 ms later: then the way back is longer than the way there, and the time is wrong by half of that
void tip_time_waits(bool on);

typedef struct {  // the packet in work
    uint8_t *frame;
    void *packet;
    uint8_t *data;
    uint32_t bytes, room;
    bool kept;  // by tip_keep(), it is not free again. Else that has copied it
} tip_in_t;

uint8_t *tip_frame_new(uint32_t bytes);   // one at a time, 2 bytes before a multiple of 4. NULL = not now
bool tip_frame_send(uint32_t net);        // the one from tip_frame_new(). False = it got lost
bool tip_frame_back(uint32_t net, uint8_t *frame, uint32_t bytes);  // sends a received one that was changed in its place.
                                          // False = not now, and it is as it was
#if TIP_LENT
void tip_packet_free(void *packet);
#endif
uint32_t tip_lock(void);                  // no interrupt may call tip_block_take() until tip_unlock()
void tip_unlock(uint32_t was);
uint32_t net_random(void);
uint32_t tip_us(void);                    // a clock in microseconds, for tip_echo_ask()
uint32_t net_hash(const uint32_t x[4]);   // with a secret, that nobody else can calculate. For RFC 6528
// A socket for a new connection to this listener, or NULL. tip_wants() says before how many it would get
tip_socket_t *tip_accepts(tip_socket_t *listener);
uint32_t tip_wants(const tip_socket_t *listener);
uint32_t tip_waiting(const tip_socket_t *listener);  // so many clients wait for a socket, in the order they came
// A datagram before the sockets get it. True = it was for a protocol in the chip
bool tip_datagram(const tip_ends_t *e, const tip_in_t *in);

// ---- Between the files ---------------------------------------------------------------------------

typedef struct __attribute__((packed)) {
    uint8_t to[6], from[6];
    uint16_t type;
} ethernet_t;
typedef struct __attribute__((packed)) {
    uint8_t version, service;
    uint16_t bytes, id, fragment;
    uint8_t ttl, protocol;
    uint16_t sum;
    uint32_t from, to;
} ip_t;
typedef struct __attribute__((packed)) {
    uint16_t from, to;
    uint32_t seq, ack;
    uint8_t length, flags;
    uint16_t window, sum, urgent;
} tcp_t;

enum { IP_ICMP = 1, IP_TCP = 6, IP_UDP = 17 };

static inline uint16_t swap16(uint16_t v) { return __builtin_bswap16(v); }
static inline uint32_t swap32(uint32_t v) { return __builtin_bswap32(v); }
static inline int32_t after(uint32_t a, uint32_t b) { return (int32_t)(a - b); }  // > 0: a is later than b
static inline uint32_t least(uint32_t a, uint32_t b) { return a < b ? a : b; }
static inline uint32_t most(uint32_t a, uint32_t b) { return a > b ? a : b; }

bool tcp_segment(const tip_ends_t *e, const tcp_t *h, uint32_t header_bytes, tip_in_t *in);  // true = kept
void tcp_round(tip_socket_t *s);
void tcp_rounds(void);  // those without a socket
void tcp_address(uint32_t net, uint32_t ip);  // it has changed

// Checksum of bytes, added to `sum`, which stays unfolded; tip_sum_end() gives what goes into a header
uint32_t tip_sum(uint32_t sum, const void *data, uint32_t bytes);
uint16_t tip_sum_end(uint32_t sum);
uint32_t tip_sum_ends(const tip_ends_t *e, uint32_t protocol, uint32_t bytes);  // the pseudo header
uint8_t *tip_ip_new(uint32_t bytes);  // room for so many bytes after the IP header, in a frame from tip_frame_new()
// Sends the frame with IP and Ethernet headers in front of `bytes`. mac NULL = of the next hop, which tip_mac() knows
bool tip_ip_send(const tip_ends_t *e, const uint8_t *mac, uint32_t protocol, uint32_t bytes, uint32_t ttl);
tip_sent_t tip_mac(uint32_t net, uint32_t ip, const uint8_t **mac);  // where packets for it go. TIP_LATER: has asked
void tip_mac_learn(uint32_t net, uint32_t ip, const uint8_t *mac);   // from somebody who has proved that it gets there
uint32_t tip_net_for(uint32_t ip);
bool tip_port_used(uint16_t port, bool udp, bool reuse);
void tip_forget_later(tip_socket_t *s);  // what has come after a gap
void tip_forget(tip_socket_t *s);   // frees its memory and the socket

// pool.c
tip_piece_t *tip_keep(tip_socket_t *s, tip_in_t *in);  // the packet in work. Asks tip_may_hold() before
tip_piece_t *tip_keep_request(tip_in_t *in);       // the same for a client without a socket. Asks tip_may_wait() before
void tip_drop_request(tip_piece_t *p);
tip_piece_t *tip_keep_small(tip_socket_t *s, const tip_in_t *in);  // copied into the last packet. NULL = no room there
void tip_join(tip_socket_t *s, tip_piece_t *p);    // to what can be read. rcv_nxt is its first byte
tip_piece_t *tip_last(const tip_socket_t *s);      // of that
void tip_give_back(void *packet);  // a received one
bool tip_may_wait(void);           // it is not needed for what the windows promise
void tip_drop(tip_socket_t *s, tip_piece_t *p);
bool tip_drop_latest(tip_socket_t *s);             // of those after a gap. False = there are none
bool tip_may_hold(const tip_socket_t *s, uint32_t seq);  // of the first byte
// For a segment after a gap when that is filled. False = what is left of it is behind the record, and there is no memory
bool tip_may_join(const tip_socket_t *s, uint32_t seq);
void tip_expect_over(tip_socket_t *s);            // the record does not come any more
uint32_t tip_record_end(const tip_socket_t *s);   // of the record that has memory, or rcv_nxt
uint32_t tip_may_promise(const tip_socket_t *s);   // packets, in addition to what it has promised
void tip_copy_out(const tip_socket_t *s, uint32_t at, uint8_t *to, uint32_t bytes);  // from the blocks
void tip_sent_bytes(tip_socket_t *s, uint32_t bytes);  // these are acknowledged
