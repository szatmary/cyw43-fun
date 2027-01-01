// SPDX-License-Identifier: MIT
// Limits of MQTT. Define them for the whole project to change them: the chip and the Pico must agree.
#pragma once

#ifndef MQTT_TOPIC_MAX
#define MQTT_TOPIC_MAX 255  // longest topic, at most 4095
#endif
#ifndef MQTT_CONNECT_MAX
#define MQTT_CONNECT_MAX 512  // client id, user, password and will together, with 25 bytes around them
#endif
#ifndef CYW_NET_MQTT_CLIENTS
#define CYW_NET_MQTT_CLIENTS 2  // connections to brokers at the same time. Each needs 0.7 KB in the chip
#endif
#ifndef MQTT_INFLIGHT
#define MQTT_INFLIGHT 8  // messages with QoS 1 and subscriptions that wait for the broker's answer
#endif
#ifndef MQTT_REPLY_MS
#define MQTT_REPLY_MS 15000  // a broker that owes an answer for so long is dead
#endif
