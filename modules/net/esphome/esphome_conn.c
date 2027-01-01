// SPDX-License-Identifier: MIT
// Frames as aioesphomeapi reads and writes them:
//   plain      0, length and message number as varints, message
//   encrypted  1, length (2 bytes, high first), then encrypted: message number, length (2 bytes each), message
// Before that an encrypted connection has in such frames: an empty hello of the client; ours with 1 (the only
// protocol there is), name and MAC address; then the two messages of the handshake behind a 0. Ours has 1 and a text
// instead if it failed.
#include "esphome_conn.h"
#include <string.h>
#include "monocypher.h"

enum { FIRST, HANDSHAKE, KEYS, READY, LAST };  // stage
enum { PLAIN = 0, ENCRYPTED = 1 };             // first byte of a frame
enum { HEAD = 7 };                             // bytes before a message, both kinds have at most so many
enum { START_MS = 20000, PING_MS = 60000, SILENT_MS = 150000, TIME_MS = 3600000 };
enum { API_MAJOR = 1, API_MINOR = 10 };        // the version of the protocol that all this follows

void esphome_conn_open(esphome_conn_t *c, uint8_t *rx, uint32_t rx_size, uint8_t *tx, uint32_t tx_size, uint32_t now_ms) {
    memset(c, 0, sizeof *c);
    c->rx = rx;
    c->rx_size = rx_size;
    c->tx = tx;
    c->tx_size = tx_size;
    c->began = c->heard_at = now_ms;
}

// ---- Keys ---------------------------------------------------------------------------------------

static void begin_work(esphome_device_t *d, const void *worker, const uint8_t public[32]) {
    d->worker = worker;
    d->worked = false;
    crypto_slices_x25519(&d->slices, d->secret, public);
}

static void end_work(esphome_device_t *d) {
    d->worker = NULL;
    crypto_wipe(&d->slices, sizeof d->slices);
}

void esphome_device_make_keys(esphome_device_t *d, const uint8_t random[32]) {
    static const uint8_t base[32] = {9};
    memcpy(d->secret, random, sizeof d->secret);
    begin_work(d, d, base);
}

bool esphome_device_work(esphome_device_t *d) {
    if (!d->worker || d->worked)
        return false;
    d->worked = crypto_slices_step(&d->slices);
    if (d->worked && d->worker == d) {
        memcpy(d->public, d->slices.result, sizeof d->public);
        d->spare = true;
        end_work(d);
    }
    return true;  // also now: somebody may wait for the result
}

void esphome_conn_forget(esphome_conn_t *c, esphome_device_t *d) {
    if (d->worker == c)
        end_work(d);
}

// ---- Sending ------------------------------------------------------------------------------------

static bool room(const esphome_conn_t *c) {  // for one message of any size
    return c->tx_size - (c->tx_in - c->tx_out) >= ESPHOME_FRAME_MAX;
}

static void put(esphome_conn_t *c, const uint8_t *data, uint32_t bytes) {
    uint32_t at = c->tx_in % c->tx_size, first = c->tx_size - at;
    if (first > bytes)
        first = bytes;
    memcpy(c->tx + at, data, first);
    memcpy(c->tx, data + first, bytes - first);
    c->tx_in += bytes;
}

uint32_t esphome_conn_tx(const esphome_conn_t *c, const uint8_t **data) {
    uint32_t at = c->tx_given % c->tx_size, n = c->tx_in - c->tx_given;
    *data = c->tx + at;
    return n < c->tx_size - at ? n : c->tx_size - at;
}

static uint8_t frame[ESPHOME_FRAME_MAX];

static pb_out_t start(void) {
    return (pb_out_t){frame + HEAD, frame + HEAD + ESPHOME_MESSAGE_MAX, false};
}

static void send(esphome_conn_t *c, uint32_t message, const pb_out_t *o) {
    uint32_t n = o->at - (frame + HEAD);
    if (c->encrypted) {
        uint32_t all = 4 + n + NOISE_MAC;
        uint8_t head[HEAD] = {ENCRYPTED, all >> 8, all, message >> 8, message, n >> 8, n};
        memcpy(frame, head, sizeof head);
        noise_seal(&c->ways.send, frame + 3, 4 + n);
        put(c, frame, 3 + all);
    } else {
        uint8_t head[HEAD] = {PLAIN};
        put(c, head, pb_put_varint(pb_put_varint(head + 1, n), message) - head);
        put(c, frame + HEAD, n);
    }
}

static void send_empty(esphome_conn_t *c, uint32_t message) {
    pb_out_t o = start();
    send(c, message, &o);
}

static void send_raw(esphome_conn_t *c, uint8_t first, const void *data, uint32_t bytes) {  // of the handshake
    uint8_t head[4] = {ENCRYPTED, (bytes + 1) >> 8, bytes + 1, first};
    put(c, head, sizeof head);
    put(c, data, bytes);
}

static void refuse(esphome_conn_t *c, const char *why) {
    send_raw(c, 1, why, strlen(why));
    c->stage = LAST;
}

static void send_hello(esphome_conn_t *c, const esphome_device_t *d) {
    pb_out_t o = start();
    pb_number(&o, 1, API_MAJOR);
    pb_number(&o, 2, API_MINOR);
    pb_text(&o, 3, "cyw43-fun");
    pb_text(&o, 4, d->is.name);
    send(c, API_HELLO_REPLY, &o);
}

void esphome_conn_log(esphome_conn_t *c, uint32_t level, const char *text, uint32_t bytes) {
    if (c->stage != READY || level > c->log_level || !room(c))
        return;
    pb_out_t o = start();
    pb_number(&o, 1, level);
    pb_bytes(&o, 3, text, bytes);
    send(c, API_LOGS_REPLY, &o);
}

void esphome_conn_bye(esphome_conn_t *c) {
    if (c->stage == READY && c->greeted && room(c))
        send_empty(c, API_DISCONNECT);
    c->stage = LAST;
}

// ---- Receiving ----------------------------------------------------------------------------------

void esphome_conn_rx(esphome_conn_t *c, const uint8_t *data, uint32_t bytes) {
    memcpy(c->rx + c->rx_bytes, data, bytes);
    c->rx_bytes += bytes;
}

static void drop(esphome_conn_t *c, uint32_t bytes) {
    c->rx_bytes -= bytes;
    memmove(c->rx, c->rx + bytes, c->rx_bytes);
}

static void set_time(esphome_device_t *d, pb_in_t *in, uint32_t now_ms) {
    for (pb_field_t f; pb_next(in, &f);)
        if (f.number == 1 && !f.data) {
            d->time = f.value;
            d->time_at = d->time_set_at = now_ms;
        }
}

static void set_log_level(esphome_conn_t *c, pb_in_t *in) {
    c->log_level = 0;
    for (pb_field_t f; pb_next(in, &f);)
        if (f.number == 1 && !f.data)
            c->log_level = f.value < 7 ? f.value : 7;
}

static bool on_message(esphome_conn_t *c, esphome_device_t *d, uint32_t message, const uint8_t *data, uint32_t bytes,
                       uint32_t now_ms) {
    pb_in_t in = {data, data + bytes, false};
    if (!c->greeted && message != API_HELLO && message != API_DISCONNECT && message != API_PING)
        return false;
    switch (message) {
    case API_HELLO:
        c->greeted = true;
        send_hello(c, d);
        break;
    case API_LOGIN:  // there are no passwords, so any is right
        send_empty(c, API_LOGIN_REPLY);
        break;
    case API_DISCONNECT:
        send_empty(c, API_DISCONNECT_REPLY);
        c->stage = LAST;
        break;
    case API_DISCONNECT_REPLY:
        c->stage = LAST;
        break;
    case API_PING:
        send_empty(c, API_PING_REPLY);
        break;
    case API_INFO: {
        pb_out_t o = start();
        send(c, esphome_write_info(d, &o), &o);
        break;
    }
    case API_LIST:
        c->listing = true;
        c->next_entity = 0;
        break;
    case API_STATES:
        c->subscribed = true;
        memset(c->news, 0xff, sizeof c->news);
        break;
    case API_LOGS:
        set_log_level(c, &in);
        break;
    case API_TIME_REPLY:
        set_time(d, &in, now_ms);
        break;
    default:
        esphome_read_command(d, message, &in);
    }
    return true;
}

typedef enum { NOTHING, DONE, BROKEN } step_t;

static step_t plain_frame(esphome_conn_t *c, esphome_device_t *d, uint32_t now_ms) {
    pb_in_t in = {c->rx + 1, c->rx + c->rx_bytes, false};
    uint32_t bytes, message;
    if (!pb_varint(&in, &bytes) || !pb_varint(&in, &message))
        return c->rx_bytes > 20 ? BROKEN : NOTHING;  // longer than two numbers
    uint32_t head = in.at - c->rx;
    if (bytes > c->rx_size - head)
        return BROKEN;
    if (c->rx_bytes < head + bytes)
        return NOTHING;
    if (!on_message(c, d, message, in.at, bytes, now_ms))
        return BROKEN;
    drop(c, head + bytes);
    return DONE;
}

static void hello(esphome_conn_t *c, const esphome_device_t *d) {
    char mac[18], text[ESPHOME_DEVICE_NAME_MAX + 1 + 13];
    uint32_t n = strlen(d->is.name) + 1;
    esphome_mac_text(d, mac, "0123456789abcdef", "");
    memcpy(text, d->is.name, n);
    memcpy(text + n, mac, 13);
    send_raw(c, 1, text, n + 13);
    c->stage = HANDSHAKE;
}

static step_t encrypted_frame(esphome_conn_t *c, esphome_device_t *d, uint32_t now_ms) {
    if (c->rx_bytes < 3)
        return NOTHING;
    uint32_t n = c->rx[1] << 8 | c->rx[2];
    uint8_t *data = c->rx + 3;
    if (n > c->rx_size - 3)
        return BROKEN;
    if (c->rx_bytes < 3 + n)
        return NOTHING;
    if (c->stage == FIRST) {
        if (n)
            refuse(c, "Unknown hello");
        else
            hello(c, d);
    } else if (c->stage == HANDSHAKE) {
        if (n != 1 + NOISE_MESSAGE || data[0])
            refuse(c, "Bad handshake");
        else if (!noise_start(&c->handshake, d->is.key, data + 1))
            refuse(c, "Handshake MAC failure");  // the client knows this text and asks for another key
        else
            c->stage = KEYS;
    } else {
        if (n < 4 + NOISE_MAC || !noise_unseal(&c->ways.receive, data, n - NOISE_MAC))
            return BROKEN;
        uint32_t bytes = n - NOISE_MAC - 4, said = data[2] << 8 | data[3];
        if (said > bytes || !on_message(c, d, data[0] << 8 | data[1], data + 4, said, now_ms))
            return BROKEN;
    }
    drop(c, 3 + n);
    return DONE;
}

static step_t receive(esphome_conn_t *c, esphome_device_t *d, uint32_t now_ms) {
    if (!c->rx_bytes || c->stage == KEYS || c->stage == LAST || !room(c) || !esphome_command_room(d))
        return NOTHING;
    bool encrypted = c->rx[0] == ENCRYPTED;
    if (c->rx[0] > ENCRYPTED)
        return BROKEN;
    if (c->stage == FIRST && encrypted != d->is.encrypted) {
        // The first byte of the answer tells the client what this device wants
        if (d->is.encrypted)
            refuse(c, "Encryption needed");
        else {
            send_empty(c, API_DISCONNECT);
            c->stage = LAST;
        }
        return DONE;
    }
    if (c->stage == FIRST && !encrypted)
        c->stage = READY;
    if (encrypted != d->is.encrypted)
        return BROKEN;
    return encrypted ? encrypted_frame(c, d, now_ms) : plain_frame(c, d, now_ms);
}

// False = the client has sent a key that is not allowed
static bool exchange_keys(esphome_conn_t *c, esphome_device_t *d) {
    if (!d->worker && d->spare) {
        d->spare = false;  // each pair is for one connection
        begin_work(d, c, c->handshake.theirs);
        crypto_wipe(d->secret, sizeof d->secret);
    }
    if (d->worker != c || !d->worked || !room(c))
        return true;
    uint8_t message[NOISE_MESSAGE];
    noise_handshake_t h = c->handshake;  // it shares memory with the keys
    bool good = noise_finish(&h, d->slices.result, d->public, message, &c->ways.receive, &c->ways.send);
    end_work(d);
    if (!good)
        return false;
    send_raw(c, 0, message, sizeof message);
    c->encrypted = true;
    c->stage = READY;
    return true;
}

// ---- Rounds -------------------------------------------------------------------------------------

static void send_list(esphome_conn_t *c, const esphome_device_t *d) {
    while (c->listing && room(c)) {
        if (c->next_entity == d->count) {
            send_empty(c, API_LIST_END);
            c->listing = false;
            break;
        }
        pb_out_t o = start();
        send(c, esphome_write_entity(d, c->next_entity++, &o), &o);
    }
}

static void send_states(esphome_conn_t *c, const esphome_device_t *d) {
    for (uint32_t i = 0; i < d->count && c->subscribed && !c->listing && room(c); i++) {
        if (!(c->news[i / 32] >> i % 32 & 1))
            continue;
        c->news[i / 32] &= ~(1u << i % 32);
        pb_out_t o = start();
        uint32_t message = esphome_write_state(d, i, &o);
        if (message)
            send(c, message, &o);
    }
}

static void ask(esphome_conn_t *c, const esphome_device_t *d, uint32_t now_ms) {
    if (room(c) && c->subscribed && !c->asked_time && (!d->time || now_ms - d->time_set_at > TIME_MS)) {
        c->asked_time = true;  // who does not answer is not asked again
        send_empty(c, API_TIME);
    }
    if (d->time && now_ms - d->time_set_at < TIME_MS)
        c->asked_time = false;
    if (room(c) && !c->pinged && now_ms - c->heard_at > PING_MS) {
        c->pinged = true;
        send_empty(c, API_PING);
    }
}

esphome_want_t esphome_conn_round(esphome_conn_t *c, esphome_device_t *d, uint32_t now_ms) {
    step_t s;
    while ((s = receive(c, d, now_ms)) == DONE) {
        c->heard_at = now_ms;
        c->pinged = false;
    }
    if (s == BROKEN)
        return ESPHOME_RESET;
    if (c->stage == KEYS && !exchange_keys(c, d))
        return ESPHOME_RESET;
    if (c->stage == LAST) {
        c->rx_bytes = 0;  // TCP answers unread bytes with a reset, and the client would not see our last words
        return c->tx_given == c->tx_in ? ESPHOME_CLOSE : ESPHOME_GO;
    }
    if (now_ms - c->heard_at > SILENT_MS || (!c->greeted && now_ms - c->began > START_MS))
        return ESPHOME_RESET;
    if (c->stage == READY && c->greeted) {
        send_list(c, d);
        send_states(c, d);
        ask(c, d, now_ms);
    }
    return ESPHOME_GO;
}
