// SPDX-License-Identifier: MIT
// What stands in the rings between the calls of the application (mqtt.c) and the engine (mqtt_conn.c): records without
// space between them. Both sides move their index only by whole records.
//
//   to the engine:    header, topic, data
//   from the engine:  header, topic, 2 bytes for the engine if MQTT_QOS1 is set, data
//
// A record is never longer than the MQTT packet it stands for, see mqtt_in.c and mqtt_conn_tx_out().
#pragma once
#include <stdint.h>

typedef struct {
    uint16_t topic;  // its length, and the flags
    uint16_t bytes;  // of the data. Subscriptions have none: any number but 0, it comes back with the answer
} mqtt_record_t;

enum {
    MQTT_TOPIC_BYTES = 0x0fff,
    MQTT_QOS1 = 0x1000,
    MQTT_RETAIN = 0x2000,
    // To the engine. Neither of them = a message
    MQTT_SUBSCRIBE = 0x4000,
    MQTT_UNSUBSCRIBE = 0x8000,
    // From the engine
    MQTT_AGAIN = 0x4000,    // may have come before
    MQTT_TOO_BIG = 0x8000,  // message that does not fit: the data is only its length, a uint32_t
};

// Comes before the first record: the texts for CONNECT, in the order of `texts`, without zero bytes
enum { MQTT_CLIENT_ID, MQTT_WILL_TOPIC, MQTT_WILL_DATA, MQTT_USER, MQTT_PASSWORD, MQTT_TEXTS };
typedef struct {
    uint16_t texts[MQTT_TEXTS];  // bytes of each
    uint16_t keep_alive_s;       // 0 = none
    uint8_t has;                 // 1 << MQTT_USER, 1 << MQTT_PASSWORD, 1 << MQTT_WILL_TOPIC
    uint8_t will_qos;            // 0 or 1
    uint8_t will_retain, clean;  // 0 or 1
} mqtt_setup_t;
