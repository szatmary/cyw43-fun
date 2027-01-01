// SPDX-License-Identifier: MIT
// MQTT 3.1.1 client for one broker, without sockets, clock or blocking. The owner of the TCP connection
// moves the bytes, and the indexes of the two rings that the application uses (mqtt_record.h). Pings of the
// keepalive are up to the owner too; PINGRESP may come at any time.
//
//   mqtt_conn_open()   once, with the texts of CONNECT at the start of the send ring
//   mqtt_conn_start()  whenever TCP has connected, the first time and after a failure
//
// Received bytes go to mqtt_conn_rx() as they come. In every round, in this order:
//
//   1. mqtt_conn_app()     with the indexes of the application
//   2. mqtt_conn_tx()      gives the next piece to send; mqtt_conn_tx_done() says how much of it TCP took.
//                          Until there is none, or TCP takes nothing
//   3. mqtt_conn_poll()    with the time. Says what to do with the connection
//   4. tell the application  c->in.out is its new end of the receive ring, mqtt_conn_tx_out() the new start of
//                          the send ring
//   5. the next bytes for mqtt_conn_rx(): at most mqtt_conn_room()
//
// Receiving: a message is for the application when it is complete. One with QoS 1 is acknowledged when it
// has read it. If it does not read, the room goes to 0 and the broker has to wait.
//
// Sending: a message with QoS 1 stays in the ring until the broker has acknowledged it, so start() can send
// it again on a new connection. Messages with QoS 0 that TCP had are not sent again. Subscriptions without
// an answer are forgotten at start(): whoever waits for them has seen the connection fail.
//
// After an error: c->error is set and poll() says MQTT_RESET. What was not read stays readable. Then
// connect again and call start(), or give up the connection. start() drops what is still not read: the
// application sets its index to c->in.out. The broker has no
// acknowledgement for these messages.
#pragma once
#include "mqtt_config.h"
#include "mqtt_in.h"
#include "mqtt_record.h"

typedef enum {
    MQTT_E_TIMEOUT = 1,  // ETIMEDOUT: no answer for MQTT_REPLY_MS
    MQTT_E_CUT,          // ECONNRESET: the broker has ended the connection
    MQTT_E_PROTOCOL,     // EPROTO: the broker does not follow MQTT 3.1.1, or has no such version
    MQTT_E_CLIENT_ID,    // EINVAL: refused
    MQTT_E_UNAVAILABLE,  // ECONNREFUSED: the broker has no service now
    MQTT_E_ACCESS,       // EACCES: wrong user or password, or not allowed
    MQTT_E_TOO_BIG,      // EMSGSIZE: the texts need more than MQTT_CONNECT_MAX
    MQTT_E_ARGUMENT,     // EINVAL: malformed setup or record
} mqtt_error_t;

typedef enum {
    MQTT_GO,     // nothing special
    MQTT_CLOSE,  // DISCONNECT is given to TCP: close the connection
    MQTT_RESET,  // broken, see c->error: abort it
} mqtt_want_t;

typedef struct {
    uint32_t at;  // the record in the ring
    uint16_t id;
    bool answered;
} mqtt_slot_t;

typedef struct {
    mqtt_in_t in;
    uint8_t error;      // mqtt_error_t, 0 = none
    bool connected;     // the broker has accepted us
    bool session;       // and still knows our subscriptions
    uint8_t answer;     // to a subscription: granted QoS, or 0x80 = refused
    uint16_t answered;  // mqtt_record_t.bytes of the subscription it belongs to

    bool clean, closing, over;
    bool greeted;                // CONNECT is on its way
    bool heard, moved;           // since the last poll: bytes came, and messages made progress
    uint32_t heard_at, moved_at;

    const uint8_t *ring;         // to send
    uint32_t size;
    uint32_t ready, next;        // records wait from next to ready
    uint32_t given;              // up to here TCP has it
    uint32_t tx_out;
    uint32_t stale;              // subscriptions before this are forgotten
    uint32_t read;               // the application has read the receive ring up to here

    // The current packet: own bytes, topic, own bytes, data
    const uint8_t *own;
    uint16_t own_left, topic_left, after_left, data_left;
    uint32_t at;                 // topic and data in the ring
    bool is_new;                 // not sent again
    bool has_slot;
    uint8_t head[8], after[2];

    mqtt_slot_t slots[MQTT_INFLIGHT];  // the oldest first
    uint8_t slot_count, slots_sent;    // on this connection
    uint16_t last_id;
    uint16_t connect_bytes;
    uint8_t connect[MQTT_CONNECT_MAX];
} mqtt_conn_t;

// ---- Start --------------------------------------------------------------------------------------

typedef struct {
    uint8_t *rx;  // sizes are powers of two, at most 65536
    const uint8_t *tx;
    uint32_t rx_size, tx_size;
    uint32_t rx_at, tx_at;  // both indexes of each start here; the texts of CONNECT too
} mqtt_rings_t;
// Returns 0 or an mqtt_error_t. The texts have left the ring then
int mqtt_conn_open(mqtt_conn_t *c, const mqtt_rings_t *rings, const mqtt_setup_t *setup);
void mqtt_conn_start(mqtt_conn_t *c, uint32_t now_ms);  // the receive ring is empty then

// ---- Rounds -------------------------------------------------------------------------------------

// Returns how many bytes it took: all, if there are not more than mqtt_conn_room() said
uint32_t mqtt_conn_rx(mqtt_conn_t *c, const uint8_t *data, uint32_t bytes);
void mqtt_conn_rx_end(mqtt_conn_t *c);  // the broker has ended the connection
static inline uint32_t mqtt_conn_room(const mqtt_conn_t *c) {
    return mqtt_in_room(&c->in);
}

// rx_out: the application has read up to here. tx_in: it has written up to here
void mqtt_conn_app(mqtt_conn_t *c, uint32_t rx_out, uint32_t tx_in);

typedef struct {
    const uint8_t *data;
    uint32_t bytes;  // 0 = nothing to send
} mqtt_piece_t;
mqtt_piece_t mqtt_conn_tx(mqtt_conn_t *c);
uint32_t mqtt_conn_left(const mqtt_conn_t *c);  // bytes of the packet that the last piece belongs to, with this piece
void mqtt_conn_tx_done(mqtt_conn_t *c, uint32_t bytes);

// The application may use the send ring again up to here. unacked: bytes of this connection that TCP has taken from
// mqtt_conn_tx(), but the broker's TCP has not acknowledged
uint32_t mqtt_conn_tx_out(mqtt_conn_t *c, uint32_t unacked);

mqtt_want_t mqtt_conn_poll(mqtt_conn_t *c, uint32_t now_ms);

// ---- End ----------------------------------------------------------------------------------------

// Sends what is in the ring and says goodbye, so that the broker does not send the will. Nobody would send a
// message again that is not acknowledged, so it does not wait for that; TCP has to take the rest to the broker.
// Call mqtt_conn_app() before, and go on with the rounds. New messages are dropped
void mqtt_conn_close(mqtt_conn_t *c);
