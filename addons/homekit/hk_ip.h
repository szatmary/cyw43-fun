// SPDX-License-Identifier: MIT
// HomeKit on TCP: HTTP with its own encryption, for up to HK_SESSIONS connections at once. No
// sockets, clock or blocking: the owner moves the bytes. HTTP itself comes from ../http.
//
// A connection: hk_ip_open() gives its number. Then in every round:
//
// hk_ip_rx()    takes received bytes, maybe not all: the rest again later, and tell TCP only about
//               the taken ones
// hk_ip_tx()    gives the next bytes to send, at most HK_IP_SEND. TCP must have room for so many
//               before the call, and has to copy them. Again until it gives none
// hk_ip_poll()  says what to do with the connection, see http_conn.h
//
// and hk_ip_close() when it is gone. Between the rounds of all connections call hk_work(&h->hk, now),
// see hk.h.
//
// Use TCP keepalive: the phones of a home often leave without a word.
#pragma once
#include "../../pico/http/http_conn.h"
#include "hk.h"

enum {
    HK_IP_RING_MIN = 2048,
    HK_IP_PLAIN = 1024,  // most in one encrypted frame
    HK_IP_SEND = 2 + HK_IP_PLAIN + 16,
    HK_IP_BODY_START = 32,
    HK_IP_BODY = 840,         // of a reply in one frame
    HK_IP_ITEMS = 64,         // in one request to write
    HK_IP_SILENT_MS = 60000,  // a connection without pair-verify has this long for the next request
    HK_IP_EVENT_MS = 1000,    // between two events, except those of buttons. HomeKit's own number
};

typedef struct {
    bool open, broken;
    bool busy;      // a whole request is here
    bool answered;  // its reply has begun
    bool prepared;
    uint8_t reply;      // what is written in pieces
    uint32_t next;      // and how far it is
    uint32_t read;      // the application part of the ring starts here
    uint32_t sealed;    // bytes after ring.end that are not decrypted yet
    uint32_t since;     // the last request
    uint32_t event_at;  // the last event
    uint32_t prepared_at, prepared_ms;
    uint64_t prepared_id;
    uint64_t frames_in, frames_out;
    uint8_t status[HK_IP_ITEMS];  // of the last request to write, 0 = good
    hk_session_t session;
    http_conn_t http;
    http_ring_t ring;
} hk_ip_conn_t;

typedef struct {
    hk_t hk;
    hk_ip_conn_t conn[HK_SESSIONS];
    uint8_t scratch[HK_IP_SEND];  // only within one call
    uint8_t frame[HK_IP_SEND];  // what hk_ip_tx() gives out, until its next call for any connection
} hk_ip_t;

// ring: for the received bytes until hk_ip_close(). A whole request must fit. Its size is a power of
// two, at least HK_IP_RING_MIN. -1 = all connections are in use
int hk_ip_open(hk_ip_t *h, uint32_t now_ms, uint8_t *ring, uint32_t bytes);
// One that can be closed to make room: it has not proven who it is and does not pair just now. -1 =
// none
int hk_ip_dispensable(const hk_ip_t *h);
uint32_t hk_ip_rx(hk_ip_t *h, int i, const void *data, uint32_t bytes);  // returns how many it took
uint32_t hk_ip_room(const hk_ip_t *h, int i);  // so many bytes hk_ip_rx() takes at least
void hk_ip_rx_end(hk_ip_t *h, int i);                                    // the other side has ended
uint32_t hk_ip_tx(hk_ip_t *h, int i, uint32_t now_ms, const uint8_t **data);
http_want_t hk_ip_poll(hk_ip_t *h, int i, uint32_t now_ms);
void hk_ip_close(hk_ip_t *h, int i);

// The records of the service _hap._tcp, "c#=1" and so on: call it with n = 0, 1... until it returns
// 0, else the length. Again after HK_NEWS_PAIRED
enum { HK_IP_RECORD = 3 + HK_TEXT_MAX + 1 };

uint32_t hk_ip_record(const hk_t *hk, uint32_t n, char text[HK_IP_RECORD]);
