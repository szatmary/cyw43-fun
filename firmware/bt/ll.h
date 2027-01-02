// SPDX-License-Identifier: MIT
// Our own link layer of Bluetooth LE for the Bluetooth CPU: advertising, scanning, one connection as the peripheral or the
// central with its control procedures and its encryption. hci.c is the host's side of it. See docs/own-firmware.md.
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

enum {
    LL_DATA_MOST = 247,   // bytes of data in one packet: 251 on the air with the check of the encryption
    LL_DATA_FIRST = 27,   // until both sides have agreed on more
    LL_HOST_MOST = 251,   // bytes of one packet of the host, which goes out in pieces
    LL_PACKETS = 8,       // packets of the host that wait
    LL_WHITE = 8,         // addresses in the list of allowed devices
    LL_HANDLE = 0x40,     // of the one connection
    LL_VERSION = 9,       // Bluetooth 5.0
    LL_COMPANY = 0xffff,  // none
    LL_OWN_PPM = 50,      // how wrong our clock may be
};

// Codes of the standard (volume 1, part F) that say why
enum {
    LL_OK = 0x00,
    LL_UNKNOWN_COMMAND = 0x01,
    LL_NO_CONNECTION = 0x02,
    LL_KEY_MISSING = 0x06,
    LL_NO_MEMORY = 0x07,
    LL_TIMEOUT = 0x08,
    LL_EXISTS = 0x0b,
    LL_NOT_ALLOWED = 0x0c,
    LL_UNSUPPORTED_VALUE = 0x11,
    LL_BAD_VALUE = 0x12,
    LL_PEER_ENDED = 0x13,
    LL_WE_ENDED = 0x16,
    LL_UNSUPPORTED_BY_PEER = 0x1a,
    LL_BAD_PARAMETERS = 0x1e,
    LL_UNSPECIFIED = 0x1f,
    LL_UNSUPPORTED_PDU = 0x20,
    LL_NO_ANSWER = 0x22,
    LL_COLLISION = 0x23,
    LL_INSTANT_PASSED = 0x28,
    LL_BUSY = 0x3a,
    LL_MIC_FAILURE = 0x3d,
    LL_NOT_ESTABLISHED = 0x3e,
};

enum { LL_ADV_IND, LL_ADV_DIRECT_IND, LL_ADV_NONCONN_IND, LL_SCAN_REQ, LL_SCAN_RSP, LL_CONNECT_IND, LL_ADV_SCAN_IND };

typedef struct {
    uint8_t address[6];
    bool random;
} ll_address_t;

typedef struct {
    uint16_t interval, latency, timeout;  // 1.25 ms, events, 10 ms
} ll_timing_t;

// What the host has set. hci.c writes it, ll.c reads it
typedef struct {
    uint8_t address[6], random[6];  // our public one and the random one of the host
    uint8_t features[8];
    struct {
        bool on, own_random;
        uint8_t kind, channels, filter;  // kind: of the packet, LL_ADV_...; filter: bit 0 scans, bit 1 connections only from the list
        uint32_t interval_us;
        ll_address_t target;
        uint8_t bytes, data[31], answer_bytes, answer[31];
    } adv;
    struct {
        bool on, own_random, listed, once;  // listed: only devices of the list; once: each device is reported once
        uint32_t interval_us, window_us;
    } scan;
    struct {
        bool on, own_random, listed;
        ll_address_t peer;
        ll_timing_t timing;
    } start;
    ll_address_t white[LL_WHITE];
    uint32_t white_count;
    uint8_t map[5];        // channels that the host calls good, for connections that we lead
    uint16_t send_most;    // bytes that we propose for our packets
    uint16_t quiet_10ms;   // without a packet that proves the key for so long, the host is told
} ll_config_t;
extern ll_config_t ll;

typedef struct {
    bool central, csa2;
    ll_address_t peer;
    ll_timing_t timing;
    uint8_t peer_accuracy;  // of the clock of the central, as in its request
    uint16_t send_most, hear_most;  // bytes of a packet now
} ll_link_t;

void ll_reset(void);
void ll_step(void);       // does what is due on the radio
uint32_t ll_next(void);   // when ll_step() has something to do again
bool ll_connected(void);
const ll_link_t *ll_link(void);
uint8_t ll_start(void);   // connects to ll.start.peer when it advertises
uint8_t ll_start_cancel(void);
uint8_t ll_end(uint8_t reason);
bool ll_send(bool first, const uint8_t *data, uint32_t bytes);  // false: no room, so the host has sent too much
uint8_t ll_update(const ll_timing_t *t);
uint8_t ll_channels(const uint8_t map[5]);
uint8_t ll_read_channels(uint8_t map[5]);
uint8_t ll_encrypt(const uint8_t random[8], uint16_t diversifier, const uint8_t key[16]);
uint8_t ll_key(const uint8_t *key);  // the answer to up_key_wanted(), NULL = there is none
uint8_t ll_ask_features(void);
uint8_t ll_ask_version(void);
uint8_t ll_ask_length(uint16_t send_most);
int8_t ll_dbm(void);  // of the last packet of the connection

// What hci.c gets to know
void up_connected(void);
void up_ended(uint8_t reason);
bool up_room(void);  // for one up_data()
void up_data(bool first, const uint8_t *data, uint32_t bytes);
void up_sent(void);  // one packet of ll_send() is out and acknowledged
void up_heard(uint8_t kind, const ll_address_t *from, const uint8_t *data, uint32_t bytes, int8_t dbm);
void up_key_wanted(const uint8_t random[8], uint16_t diversifier);
void up_encrypted(uint8_t status, bool again);
void up_features(uint8_t status, const uint8_t features[8]);
void up_version(uint8_t status, uint8_t version, uint16_t company, uint16_t sub);
void up_updated(uint8_t status);
void up_lengths(void);
void up_quiet(void);

// ---- pdu.c: what the air may say, and the channels --------------------------------------------------------------

typedef struct {
    uint32_t access, crc;
    uint8_t window;  // 1.25 ms
    uint16_t offset;
    ll_timing_t timing;
    uint8_t map[5], hop, accuracy;
} pdu_connect_t;

bool pdu_timing_ok(const ll_timing_t *t);
bool pdu_map_ok(const uint8_t map[5]);
bool pdu_connect(const uint8_t data[22], pdu_connect_t *c);  // false: not a request that the standard allows
bool pdu_access_ok(uint32_t access);                         // may a connection have this access address
// Is it a control packet that the standard of version 5.0 knows, with the length of its kind
bool pdu_control_ok(const uint8_t *data, uint32_t bytes);

typedef struct {
    uint8_t map[5], used[37], count, hop, unmapped;
    bool second;  // the newer way to choose
    uint16_t id;
} pdu_channels_t;

void pdu_channels(pdu_channels_t *c, const uint8_t map[5]);
uint32_t pdu_channel(pdu_channels_t *c, uint16_t event);  // call it once for each event, in their order

// ---- ccm.c: encryption of a connection --------------------------------------------------------------------------

typedef struct {
    uint8_t key[16], iv[8];
    uint64_t sent, heard;  // packets with data in each direction since the key
    bool central;
} ccm_t;

enum { CCM_CHECK = 4 };
// The key of a session. long_term as the host gives it, the lowest byte first; diversifier and iv: the part of the central
// first, each as on the air
void ccm_key(ccm_t *c, bool central, const uint8_t long_term[16], const uint8_t diversifier[16], const uint8_t iv[8]);
// header: the first byte of the packet. Both work in place; the check of 4 bytes follows the data
bool ccm_seal(ccm_t *c, uint8_t header, uint8_t *data, uint32_t bytes);  // false: all numbers are used up
bool ccm_open(ccm_t *c, uint8_t header, uint8_t *data, uint32_t bytes);  // bytes with the check; false: forged
