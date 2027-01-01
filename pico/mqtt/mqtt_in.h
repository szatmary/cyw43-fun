// SPDX-License-Identifier: MIT
// The receiving half of MQTT 3.1.1: cuts the bytes of the broker into packets and writes messages as records
// (mqtt_record.h) to the ring of the application. All input may be hostile.
#pragma once
#include <stdbool.h>
#include <stdint.h>

enum {  // types of packets
    MQTT_CONNECT = 1,
    MQTT_CONNACK,
    MQTT_PUBLISH,
    MQTT_PUBACK,
    MQTT_SUBSCRIBE_PACKET = 8,
    MQTT_SUBACK,
    MQTT_UNSUBSCRIBE_PACKET,
    MQTT_UNSUBACK,
    MQTT_PINGREQ,
    MQTT_PINGRESP,
    MQTT_DISCONNECT,
};

// Counts run freely, the place in the ring is count % size
typedef struct {
    uint8_t *ring;
    uint32_t size;    // a power of two, at most 65536
    uint32_t out;     // whole records end here
    uint32_t write;   // and the one that is arriving here
    uint32_t freed;   // the ring is needed from here on
    uint32_t left;    // of the packet
    uint32_t bytes;   // of the data
    uint16_t topic, topic_left;
    uint16_t flags;   // of the record
    uint8_t phase, first, count;
    bool mute;        // no more messages for the application
    bool drops;       // this message
    uint8_t body[3];  // of a packet that is no message
} mqtt_in_t;

void mqtt_in_start(mqtt_in_t *in);  // a new connection
// Takes bytes up to the end of a packet, and tells its type, or 0. Returns how many it took: less than all
// without the end of a packet = the ring is full
uint32_t mqtt_in(mqtt_in_t *in, const uint8_t *data, uint32_t bytes, int *packet);
bool mqtt_in_bad(const mqtt_in_t *in);
// So many bytes are sure to be taken, whatever they are
uint32_t mqtt_in_room(const mqtt_in_t *in);
void mqtt_in_mute(mqtt_in_t *in);
