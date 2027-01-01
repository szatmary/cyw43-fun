// SPDX-License-Identifier: MIT
#include "mqtt_conn.h"
#include <string.h>

enum { REFUSED = 0x80 };  // in SUBACK
_Static_assert(MQTT_INFLIGHT < 256 && MQTT_CONNECT_MAX < 16384, "");

static void fail(mqtt_conn_t *c, mqtt_error_t error) {
    if (!c->error)
        c->error = error;
    c->connected = false;
}

static bool before(uint32_t a, uint32_t b) {  // for counts that run freely
    return (int32_t)(a - b) < 0;
}

static mqtt_record_t record_at(const uint8_t *ring, uint32_t size, uint32_t at) {
    mqtt_record_t r;
    for (uint32_t i = 0; i < sizeof r; i++)
        ((uint8_t *)&r)[i] = ring[(at + i) % size];
    return r;
}

static uint8_t *put16(uint8_t *to, uint32_t v) {
    to[0] = v >> 8;
    to[1] = v;
    return to + 2;
}

static uint8_t *put_length(uint8_t *to, uint32_t n) {
    for (; n > 127; n >>= 7)
        *to++ = n | 128;
    *to++ = n;
    return to;
}

// ---- Start --------------------------------------------------------------------------------------

int mqtt_conn_open(mqtt_conn_t *c, const mqtt_rings_t *rings, const mqtt_setup_t *setup) {
    static const uint8_t name[] = {0, 4, 'M', 'Q', 'T', 'T', 4};
    enum { SMALLEST = sizeof(mqtt_record_t) + MQTT_TOPIC_MAX + 2 + 4 + 4, FIXED = sizeof name + 3 };

    uint32_t length = FIXED, texts = 0;
    bool will = setup->has & 1 << MQTT_WILL_TOPIC;
    uint32_t has = setup->has | 1 << MQTT_CLIENT_ID | will << MQTT_WILL_DATA;
    for (int i = 0; i < MQTT_TEXTS; i++) {
        if (setup->texts[i] && !(has & 1 << i))
            return MQTT_E_ARGUMENT;
        texts += setup->texts[i];
        length += has & 1 << i ? 2 + setup->texts[i] : 0;
    }
    bool password_alone = (has & (1 << MQTT_USER | 1 << MQTT_PASSWORD)) == 1 << MQTT_PASSWORD;
    bool no_will = will ? !setup->texts[MQTT_WILL_TOPIC] : setup->will_qos || setup->will_retain;
    if (password_alone || no_will || setup->will_qos > 1 || setup->will_retain > 1 || setup->clean > 1 ||
        (!setup->texts[MQTT_CLIENT_ID] && !setup->clean) || rings->rx_size < SMALLEST || texts > rings->tx_size)
        return MQTT_E_ARGUMENT;
    if (length + 1 + (length > 127 ? 2 : 1) > sizeof c->connect)
        return MQTT_E_TOO_BIG;

    memset(c, 0, sizeof *c);
    uint8_t *to = c->connect;
    *to++ = MQTT_CONNECT << 4;
    to = put_length(to, length);
    memcpy(to, name, sizeof name);
    to += sizeof name;
    *to++ = setup->clean << 1 | will << 2 | setup->will_qos << 3 | setup->will_retain << 5 |
            !!(has & 1 << MQTT_PASSWORD) << 6 | !!(has & 1 << MQTT_USER) << 7;
    to = put16(to, setup->keep_alive_s);
    uint32_t at = rings->tx_at;
    for (int i = 0; i < MQTT_TEXTS; i++) {
        if (has & 1 << i)
            to = put16(to, setup->texts[i]);
        for (uint32_t n = setup->texts[i]; n; n--)
            *to++ = rings->tx[at++ % rings->tx_size];
    }
    c->connect_bytes = to - c->connect;
    c->clean = setup->clean;
    c->keep_alive_s = setup->keep_alive_s;
    c->ring = rings->tx;
    c->size = rings->tx_size;
    c->ready = c->next = c->given = c->tx_out = at;
    c->in.ring = rings->rx;
    c->in.size = rings->rx_size;
    c->in.out = c->in.freed = c->read = rings->rx_at;
    return 0;
}

static void drop_first_slot(mqtt_conn_t *c) {
    c->slot_count--;
    memmove(c->slots, c->slots + 1, c->slot_count * sizeof c->slots[0]);
}

static uint32_t kind_of(const mqtt_conn_t *c, uint32_t at) {
    return record_at(c->ring, c->size, at).topic & (MQTT_SUBSCRIBE | MQTT_UNSUBSCRIBE);
}

void mqtt_conn_start(mqtt_conn_t *c, uint32_t now) {
    int kept = 0;
    for (int i = 0; i < c->slot_count; i++)
        if (!c->slots[i].answered && !kind_of(c, c->slots[i].at))
            c->slots[kept++] = c->slots[i];
    c->slot_count = kept;
    c->slots_sent = 0;
    c->stale = c->ready;
    c->given = c->next;
    c->own_left = c->topic_left = c->after_left = c->data_left = 0;
    c->error = 0;
    c->connected = c->session = c->greeted = c->ping_wanted = c->ping_owed = false;
    c->heard_at = c->sent_at = c->moved_at = now;
    mqtt_in_start(&c->in);
    c->read = c->in.freed = c->in.out;
}

// ---- Receiving ----------------------------------------------------------------------------------

static void on_connack(mqtt_conn_t *c, uint8_t flags, uint8_t code) {
    static const uint8_t errors[] = {0, MQTT_E_PROTOCOL, MQTT_E_CLIENT_ID, MQTT_E_UNAVAILABLE, MQTT_E_ACCESS, MQTT_E_ACCESS};
    if (!c->greeted || c->own_left || c->connected || flags > 1 || code >= sizeof errors ||
        (flags && (code || c->clean)))
        fail(c, MQTT_E_PROTOCOL);
    else if (code)
        fail(c, errors[code]);
    else {
        c->connected = true;
        c->session = flags;
    }
}

static bool sends(const mqtt_conn_t *c) {
    return c->own_left || c->topic_left || c->after_left || c->data_left;
}

static void on_answer(mqtt_conn_t *c, int type, uint32_t id, uint8_t code) {
    uint32_t kind = type == MQTT_SUBACK ? MQTT_SUBSCRIBE : type == MQTT_UNSUBACK ? MQTT_UNSUBSCRIBE : 0;
    int complete = c->slots_sent - (c->has_slot && sends(c)), i = 0;
    while (i < complete && (c->slots[i].id != id || c->slots[i].answered))
        i++;
    if (i >= complete || kind_of(c, c->slots[i].at) != kind || (code > 1 && code != REFUSED)) {
        fail(c, MQTT_E_PROTOCOL);
        return;
    }
    if (kind) {
        c->answer = code;
        c->answered = record_at(c->ring, c->size, c->slots[i].at).bytes;
    }
    c->slots[i].answered = true;
    while (c->slots_sent && c->slots[0].answered) {
        drop_first_slot(c);
        c->slots_sent--;
        c->moved = true;
    }
}

static void on_packet(mqtt_conn_t *c, int type) {
    const uint8_t *b = c->in.body;
    if (type == MQTT_CONNACK)
        on_connack(c, b[0], b[1]);
    else if (!c->connected)
        fail(c, MQTT_E_PROTOCOL);
    else if (type == MQTT_PINGRESP)
        c->ping_owed = false;
    else if (type != MQTT_PUBLISH)
        on_answer(c, type, b[0] << 8 | b[1], type == MQTT_SUBACK ? b[2] : 0);
}

uint32_t mqtt_conn_rx(mqtt_conn_t *c, const uint8_t *data, uint32_t bytes) {
    uint32_t used = 0;
    while (used < bytes && !c->error && !c->over) {
        int type;
        uint32_t n = mqtt_in(&c->in, data + used, bytes - used, &type);
        used += n;
        c->heard |= n > 0;
        if (mqtt_in_bad(&c->in))
            fail(c, MQTT_E_PROTOCOL);
        else if (type)
            on_packet(c, type);
        else
            break;  // it has all, or the ring is full
    }
    return c->error || c->over ? bytes : used;
}

void mqtt_conn_rx_end(mqtt_conn_t *c) {
    if (!c->over)
        fail(c, MQTT_E_CUT);
}

// Frees what the Pico has read, up to the next message that needs a PUBACK. Returns the place of its number, or 0
static uint32_t release(mqtt_conn_t *c, uint32_t *id_at) {
    while (c->in.freed != c->read) {
        mqtt_record_t r = record_at(c->in.ring, c->in.size, c->in.freed);
        uint32_t qos1 = r.topic & MQTT_QOS1 ? 2 : 0, topic = r.topic & MQTT_TOPIC_BYTES;
        uint32_t size = sizeof r + topic + qos1 + r.bytes;
        if (before(c->read, c->in.freed + size))
            return 0;
        if (qos1) {
            *id_at = c->in.freed + sizeof r + topic;
            return size;
        }
        c->in.freed += size;
    }
    return 0;
}

void mqtt_conn_pico(mqtt_conn_t *c, uint32_t rx_out, uint32_t tx_in) {
    uint32_t id_at;
    c->read = rx_out;
    c->ready = tx_in;
    release(c, &id_at);
}

// ---- Sending ------------------------------------------------------------------------------------

static void send_own(mqtt_conn_t *c, const uint8_t *data, uint32_t bytes) {
    c->own = data;
    c->own_left = bytes;
}

static void send_empty(mqtt_conn_t *c, int type) {
    c->head[0] = type << 4;
    c->head[1] = 0;
    send_own(c, c->head, 2);
}

static bool send_puback(mqtt_conn_t *c) {
    uint32_t id_at, size = release(c, &id_at);
    if (!size)
        return false;
    c->head[0] = MQTT_PUBACK << 4;
    c->head[1] = 2;
    c->head[2] = c->in.ring[id_at % c->in.size];
    c->head[3] = c->in.ring[(id_at + 1) % c->in.size];
    send_own(c, c->head, 4);
    c->in.freed += size;
    return true;
}

// Starts the packet of a record. id 0 = QoS 0
static void send_record(mqtt_conn_t *c, uint32_t at, mqtt_record_t r, uint32_t id, bool again) {
    uint32_t topic = r.topic & MQTT_TOPIC_BYTES, kind = r.topic & (MQTT_SUBSCRIBE | MQTT_UNSUBSCRIBE);
    uint8_t *to = c->head;
    c->at = at + sizeof r;
    c->topic_left = topic;
    if (kind) {
        bool subscribes = kind == MQTT_SUBSCRIBE;
        *to++ = (subscribes ? MQTT_SUBSCRIBE_PACKET : MQTT_UNSUBSCRIBE_PACKET) << 4 | 2;
        to = put_length(to, 4 + topic + subscribes);
        to = put16(to, id);
        c->after[0] = !!(r.topic & MQTT_QOS1);
        c->after_left = subscribes;
    } else {
        *to++ = MQTT_PUBLISH << 4 | again << 3 | (id ? 1 << 1 : 0) | !!(r.topic & MQTT_RETAIN);
        to = put_length(to, 2 + topic + (id ? 2 : 0) + r.bytes);
        put16(c->after, id);
        c->after_left = id ? 2 : 0;
        c->data_left = r.bytes;
    }
    to = put16(to, topic);
    send_own(c, c->head, to - c->head);
    c->is_new = !again;
    c->has_slot = id;
}

static bool send_again(mqtt_conn_t *c) {
    if (c->slots_sent == c->slot_count)
        return false;
    const mqtt_slot_t *s = &c->slots[c->slots_sent++];
    send_record(c, s->at, record_at(c->ring, c->size, s->at), s->id, true);
    return true;
}

static bool send_next(mqtt_conn_t *c) {
    while (c->next != c->ready) {
        uint32_t at = c->next, waits = c->ready - at;
        mqtt_record_t r = record_at(c->ring, c->size, at);
        uint32_t topic = r.topic & MQTT_TOPIC_BYTES, kind = r.topic & (MQTT_SUBSCRIBE | MQTT_UNSUBSCRIBE);
        uint32_t size = sizeof r + topic + (kind ? 0 : r.bytes);
        if (waits > c->size || waits < sizeof r || waits < size || !topic || kind == (MQTT_SUBSCRIBE | MQTT_UNSUBSCRIBE)) {
            fail(c, MQTT_E_ARGUMENT);
            return false;
        }
        if (kind && before(at, c->stale)) {
            c->next = c->given = at + size;
            continue;
        }
        if (before(c->stale, at))
            c->stale = at;  // never so far behind that the comparison turns around
        uint32_t id = 0;
        if (kind || r.topic & MQTT_QOS1) {
            if (c->slot_count == MQTT_INFLIGHT)
                return false;
            c->last_id += c->last_id == 0xffff ? 2 : 1;  // 0 is no number
            id = c->last_id;
            c->slots[c->slot_count++] = (mqtt_slot_t){.at = at, .id = id};
            c->slots_sent++;
        }
        c->next = at + size;
        send_record(c, at, r, id, false);
        c->given = c->at;
        return true;
    }
    return false;
}

static bool send_packet(mqtt_conn_t *c) {
    c->has_slot = false;
    if (!c->greeted) {
        c->greeted = true;
        send_own(c, c->connect, c->connect_bytes);
        return true;
    }
    if (!c->connected)
        return false;
    if (send_puback(c))
        return true;
    if (c->ping_wanted) {
        c->ping_wanted = false;
        send_empty(c, MQTT_PINGREQ);
        return true;
    }
    if (send_again(c) || send_next(c))
        return true;
    if (!c->closing || c->slot_count || c->error)
        return false;
    c->over = true;
    c->connected = false;
    send_empty(c, MQTT_DISCONNECT);
    return true;
}

mqtt_piece_t mqtt_conn_tx(mqtt_conn_t *c) {
    if (c->error || (!sends(c) && !send_packet(c)))
        return (mqtt_piece_t){0};
    if (!c->own_left && !c->topic_left && c->after_left) {
        send_own(c, c->after, c->after_left);
        c->after_left = 0;
    }
    if (c->own_left)
        return (mqtt_piece_t){c->own, c->own_left, true};
    uint32_t at = c->at % c->size, n = c->topic_left ? c->topic_left : c->data_left;
    return (mqtt_piece_t){c->ring + at, n < c->size - at ? n : c->size - at, false};
}

void mqtt_conn_tx_done(mqtt_conn_t *c, uint32_t bytes) {
    if (!bytes)
        return;
    c->sent = true;
    if (c->own_left) {
        c->own += bytes;
        c->own_left -= bytes;
        return;
    }
    if (c->topic_left)
        c->topic_left -= bytes;
    else
        c->data_left -= bytes;
    c->at += bytes;
    c->moved = true;
    if (c->is_new)
        c->given = c->at;
}

// Bytes that TCP still needs are the last ones it got. They stand for at least as much of the ring, because
// the header of a record is not longer than what the packet has around topic and data.
// Messages that are sent again keep their slot until the broker has them
uint32_t mqtt_conn_tx_out(mqtt_conn_t *c, uint32_t unacked) {
    uint32_t out = c->given - unacked;
    if (c->slot_count && before(c->slots[0].at, out))
        out = c->slots[0].at;
    if (before(c->tx_out, out))
        c->tx_out = out;
    return c->tx_out;
}

// ---- Time and end -------------------------------------------------------------------------------

static void keep_alive(mqtt_conn_t *c, uint32_t now) {
    uint32_t limit = c->keep_alive_s * 750u;  // well before the broker gives up
    bool silent = !c->ping_owed && now - c->heard_at >= limit;
    if (!limit || (now - c->sent_at < limit && !silent))
        return;
    if (!c->ping_owed)
        c->ping_at = now;
    c->ping_wanted = c->ping_owed = true;
    c->sent_at = now;
}

mqtt_want_t mqtt_conn_poll(mqtt_conn_t *c, uint32_t now) {
    if (c->error)
        return MQTT_RESET;
    if (c->over && !c->own_left)
        return MQTT_CLOSE;
    // With little room TCP may hold the broker back. Then its silence says nothing
    bool blocked = mqtt_conn_room(c) < c->in.size / 2;
    if (c->heard || blocked)
        c->heard_at = now;
    if (c->sent)
        c->sent_at = now;
    if (c->moved || blocked || (!c->slot_count && !c->closing))
        c->moved_at = now;
    c->heard = c->sent = c->moved = false;
    bool no_ping = c->ping_owed && now - c->ping_at >= MQTT_REPLY_MS;
    bool silent = (!c->connected || no_ping) && now - c->heard_at >= MQTT_REPLY_MS;
    if (silent || now - c->moved_at >= MQTT_REPLY_MS) {
        fail(c, MQTT_E_TIMEOUT);
        return MQTT_RESET;
    }
    if (c->connected)
        keep_alive(c, now);
    return MQTT_GO;
}

void mqtt_conn_close(mqtt_conn_t *c) {
    c->closing = true;
    mqtt_in_mute(&c->in);
    if (!c->connected) {
        c->over = true;
        c->own_left = 0;
    }
}
