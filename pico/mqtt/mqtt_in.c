// SPDX-License-Identifier: MIT
#include "mqtt_in.h"
#include <string.h>
#include "mqtt_config.h"
#include "mqtt_record.h"

_Static_assert(MQTT_TOPIC_MAX <= MQTT_TOPIC_BYTES, "the record has 12 bits for it");

enum { TYPE, LENGTH, TOPIC_LENGTH, TOPIC, ID, DATA, BODY, BAD };  // phase

// A record gets its header, or the length of a message that is too big, after the bytes it comes from.
// This much of the ring is kept for it.
enum { MARGIN = sizeof(mqtt_record_t) };
_Static_assert(MARGIN == sizeof(uint32_t), "");

static uint32_t space(const mqtt_in_t *in) {
    return in->size - (in->write - in->freed);
}

static void store(mqtt_in_t *in, uint32_t to, const void *data, uint32_t n) {
    uint32_t at = to % in->size, first = n < in->size - at ? n : in->size - at;
    memcpy(in->ring + at, data, first);
    memcpy(in->ring, (const uint8_t *)data + first, n - first);
}

static void append(mqtt_in_t *in, const void *data, uint32_t n) {
    store(in, in->write, data, n);
    in->write += n;
}

void mqtt_in_start(mqtt_in_t *in) {
    in->phase = TYPE;
    in->write = in->out;
}

bool mqtt_in_bad(const mqtt_in_t *in) {
    return in->phase == BAD;
}

uint32_t mqtt_in_room(const mqtt_in_t *in) {
    uint32_t n = in->mute ? in->size : space(in);
    return n > MARGIN ? n - MARGIN : 0;
}

void mqtt_in_mute(mqtt_in_t *in) {
    in->mute = in->drops = true;
    in->write = in->out;
}

static bool type_valid(uint8_t first) {
    int type = first >> 4, flags = first & 15;
    if (type == MQTT_PUBLISH) {
        int qos = flags >> 1 & 3;
        return qos == 1 || (qos == 0 && !(flags & 8));  // QoS 2 was never asked for
    }
    return !flags && (type == MQTT_CONNACK || type == MQTT_PUBACK || type == MQTT_SUBACK ||
                      type == MQTT_UNSUBACK || type == MQTT_PINGRESP);
}

// The length is known
static bool start_body(mqtt_in_t *in) {
    int type = in->first >> 4;
    in->count = 0;
    if (type == MQTT_PUBLISH) {
        in->phase = TOPIC_LENGTH;
        return in->left >= 2;
    }
    in->phase = BODY;
    return in->left == (type == MQTT_PINGRESP ? 0 : type == MQTT_SUBACK ? 3 : 2);
}

// The topic's length is known
static bool start_message(mqtt_in_t *in) {
    bool qos1 = in->first & 2;
    uint32_t around = in->topic + (qos1 ? 2 : 0);
    if (!in->topic || in->left < around)
        return false;
    in->bytes = in->left - around;
    in->topic_left = in->topic;
    in->flags = (qos1 ? MQTT_QOS1 : 0) | (in->first & 1 ? MQTT_RETAIN : 0) | (in->first & 8 ? MQTT_AGAIN : 0);
    if (in->topic > MQTT_TOPIC_MAX || sizeof(mqtt_record_t) + in->left > in->size - MARGIN)
        in->flags |= MQTT_TOO_BIG;
    in->drops = in->mute;
    if (!in->drops)
        in->write += sizeof(mqtt_record_t);
    in->phase = TOPIC;
    return true;
}

static void finish_message(mqtt_in_t *in) {
    if (in->drops)
        return;
    uint32_t bytes = in->bytes;
    if (in->flags & MQTT_TOO_BIG) {
        append(in, &in->bytes, sizeof in->bytes);
        bytes = sizeof in->bytes;
    }
    uint32_t topic = in->topic < MQTT_TOPIC_MAX ? in->topic : MQTT_TOPIC_MAX;
    mqtt_record_t r = {topic | in->flags, bytes};
    store(in, in->out, &r, sizeof r);
    in->out = in->write;
}

// Phases that go byte by byte. False = malformed
static bool take(mqtt_in_t *in, uint8_t b) {
    switch (in->phase) {
    case TYPE:
        in->first = b;
        in->left = in->count = 0;
        in->phase = LENGTH;
        return type_valid(b);
    case LENGTH:
        in->left |= (uint32_t)(b & 127) << 7 * in->count++;
        return b & 128 ? in->count < 4 : start_body(in);
    case TOPIC_LENGTH:
        in->left--;
        in->topic = in->topic << 8 | b;
        return ++in->count < 2 || start_message(in);
    case TOPIC:
        in->left--;
        if (!in->drops && in->topic - in->topic_left < MQTT_TOPIC_MAX)
            append(in, &b, 1);
        if (!--in->topic_left) {
            in->phase = in->flags & MQTT_QOS1 ? ID : DATA;
            in->count = 0;
        }
        return b && b != '+' && b != '#';
    case ID:
        in->left--;
        if (!in->drops)
            append(in, &b, 1);
        in->body[in->count++] = b;
        if (in->count < 2)
            return true;
        in->phase = DATA;
        return in->body[0] || in->body[1];
    default:  // BODY
        in->left--;
        in->body[in->count++] = b;
        return true;
    }
}

static uint32_t take_data(mqtt_in_t *in, const uint8_t *data, uint32_t n) {
    if (n > in->left)
        n = in->left;
    bool stores = !in->drops && !(in->flags & MQTT_TOO_BIG);
    if (stores) {
        if (n > space(in))
            n = space(in);
        append(in, data, n);
    }
    in->left -= n;
    return n;
}

// The ring has what the next byte may need
static bool fits(const mqtt_in_t *in) {
    bool ends_big = in->flags & MQTT_TOO_BIG && in->left == 1;
    if (in->phase == TOPIC_LENGTH)
        return in->mute || space(in) >= sizeof(mqtt_record_t);
    if (in->phase != TOPIC && in->phase != ID && in->phase != DATA)
        return true;
    return in->drops || space(in) >= 1 + (ends_big ? sizeof in->bytes : 0);
}

uint32_t mqtt_in(mqtt_in_t *in, const uint8_t *data, uint32_t bytes, int *packet) {
    uint32_t used = 0;
    *packet = 0;
    while (used < bytes && !*packet && fits(in)) {
        if (in->phase == DATA) {
            uint32_t n = bytes - used;
            if (in->flags & MQTT_TOO_BIG && in->left > 1 && n >= in->left)
                n = in->left - 1;  // the last one only if its length fits
            used += take_data(in, data + used, n);
        } else if (!take(in, data[used++])) {
            in->phase = BAD;
            break;
        }
        if (in->phase >= DATA && !in->left) {
            if (in->phase == DATA)
                finish_message(in);
            in->phase = TYPE;
            *packet = in->first >> 4;
        }
    }
    return used;
}
