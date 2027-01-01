// SPDX-License-Identifier: MIT
// One connection of a client of the native API (Home Assistant), without sockets and clock. The owner of the TCP
// connection moves the bytes:
//
//   esphome_conn_rx()       received bytes, at most esphome_conn_room()
//   esphome_conn_round()    in every round of the main loop. Says what to do with the connection
//   esphome_conn_tx()       gives the next piece for TCP, which stays in place until it is acknowledged;
//                           esphome_conn_given() says how much of it TCP took, esphome_conn_acked() what has arrived
//
// A new connection needs two long calculations. esphome_device_work() does them in slices.
#pragma once
#include "esphome_device.h"
#include "esphome_noise.h"

enum { ESPHOME_MESSAGE_MAX = 420 };                                  // longest one that we send, without frame
enum { ESPHOME_FRAME_MAX = 3 + 4 + ESPHOME_MESSAGE_MAX + NOISE_MAC };

typedef enum {
    ESPHOME_GO,
    ESPHOME_CLOSE,  // the last bytes are on their way: close it
    ESPHOME_RESET,  // broken, or silent for too long
} esphome_want_t;

typedef struct {
    uint8_t stage;
    bool encrypted;
    bool greeted;     // it has said hello
    bool subscribed;  // wants the states
    bool listing, pinged, asked_time;
    uint8_t log_level;
    uint32_t next_entity;  // to list
    uint32_t news[(ESPHOME_ENTITIES + 31) / 32];  // states it has not seen
    uint32_t began, heard_at;

    uint8_t *rx, *tx;  // tx_size is a power of two
    uint32_t rx_size, tx_size;
    uint32_t rx_bytes;
    uint32_t tx_in, tx_given, tx_out;

    union {
        noise_handshake_t handshake;
        struct {
            noise_way_t receive, send;
        } ways;
    };
} esphome_conn_t;

void esphome_conn_open(esphome_conn_t *c, uint8_t *rx, uint32_t rx_size, uint8_t *tx, uint32_t tx_size, uint32_t now_ms);

static inline uint32_t esphome_conn_room(const esphome_conn_t *c) {
    return c->rx_size - c->rx_bytes;
}
void esphome_conn_rx(esphome_conn_t *c, const uint8_t *data, uint32_t bytes);

esphome_want_t esphome_conn_round(esphome_conn_t *c, esphome_device_t *d, uint32_t now_ms);

uint32_t esphome_conn_tx(const esphome_conn_t *c, const uint8_t **data);  // returns the bytes, 0 = nothing
static inline void esphome_conn_given(esphome_conn_t *c, uint32_t bytes) {
    c->tx_given += bytes;
}
static inline void esphome_conn_acked(esphome_conn_t *c, uint32_t bytes) {
    c->tx_out += bytes;
}

static inline void esphome_conn_news(esphome_conn_t *c, uint32_t entity) {
    c->news[entity / 32] |= 1u << entity % 32;
}
// Drops the line if the client does not want it, or is too slow
void esphome_conn_log(esphome_conn_t *c, uint32_t level, const char *text, uint32_t bytes);
void esphome_conn_bye(esphome_conn_t *c);  // the device goes: tells the client, then ESPHOME_CLOSE

// The connection is gone: nobody calculates for it any more. May be called again
void esphome_conn_forget(esphome_conn_t *c, esphome_device_t *d);

static inline bool esphome_device_needs_keys(const esphome_device_t *d) {
    return !d->spare && !d->worker;
}
void esphome_device_make_keys(esphome_device_t *d, const uint8_t random[32]);  // 32 bytes that nobody knows
bool esphome_device_work(esphome_device_t *d);  // in every round, a few ms. True = there is more to do
