// SPDX-License-Identifier: MIT
// MQTT 3.1.1 client on top of the sockets in the Wi-Fi chip. A connection to a broker is a file descriptor,
// used with the calls below and with cyw_poll(), cyw_nonblock(), SO_RCVTIMEO, SO_SNDTIMEO and
// cyw_closesocket() of cyw_net.h. cyw_send() and cyw_recv() fail with EOPNOTSUPP.
//
// Functions return -1 and set errno on failure. Besides the errors of sockets:
//   EACCES        the broker refuses the user, the password or the subscription
//   ECONNREFUSED  nobody listens there, or the broker has no service now
//   EPROTO        the broker does not follow MQTT 3.1.1
//   EMSGSIZE      too long, see each call
//   ETIMEDOUT     the broker has not answered for MQTT_REPLY_MS
//   ECONNRESET    the broker has ended the connection
// After the last three the connection is over; what has arrived can still be received. mqtt_reconnect() makes
// a new one.
//
// MQTT itself runs on the Pico, inside of the calls of this file and of cyw_net.h; any call that looks at a socket, or
// waits, serves all connections. The pings of the keepalive come from the chip. So a program that makes no calls for
// minutes stays connected, and what the broker sends waits. But with QoS 1 messages wait from the ninth that is not
// acknowledged, and with cyw_nonblock() all that could not go to the chip at once: mqtt_flush() waits until everything has
// arrived.
//
//   int fd = mqtt_open("192.168.1.10", 1883, NULL);
//   mqtt_subscribe(fd, "lamp/set", 1);
//   mqtt_publish(fd, "lamp/state", "on", 2, 1, true);
//   while ((n = mqtt_receive(fd, &message, data, sizeof data)) >= 0) ...
//
// cyw_poll(): POLLIN = a message waits. POLLOUT = connected, and half of the send buffer is free.
// POLLHUP = the connection is over.
//
// Without the option tls_name user, password and messages are readable on the network; with it see
// ../tls/cyw_tls.h for more errors. Texts should be UTF-8, that is not
// checked.
#pragma once
#include "cyw_net.h"
#include "mqtt_config.h"
#include "mqtt_options.h"
#ifdef __cplusplus
extern "C" {
#endif

// ---- Connection ---------------------------------------------------------------------------------

// The options are in mqtt_options.h: client id, user, password, will and others.
// Connects and waits until the broker has accepted. options NULL = all 0.
// EMSGSIZE = the texts of the options need more than MQTT_CONNECT_MAX
int mqtt_open(const char *host, uint16_t port, const mqtt_options_t *options);

// After a failure: connects again to the same address with the same options, and sends messages with QoS 1 that
// were not acknowledged again. Returns 1 if the broker still has the subscriptions, 0 if they are needed again.
// Messages that were not received yet are dropped: call mqtt_receive() until it fails first. With `persistent`
// and QoS 1 the broker sends them again.
// With cyw_nonblock() -1 and EINPROGRESS; call it again after POLLOUT or POLLHUP
int mqtt_reconnect(int fd);

// cyw_closesocket(fd) returns when the chip has the rest, with cyw_nonblock() at once, and then that goes on in later calls.
// The chip sends it and tells the broker goodbye, which then drops the will. Messages that were not received are lost, except with `persistent` and QoS 1

// ---- Messages -----------------------------------------------------------------------------------

// Sends a message; waits for room in the send buffer, and until the chip has it. Returns 0.
//   qos     0 = may get lost. 1 = it is kept until the broker has it, and it may arrive twice
//   retain  the broker keeps it for those who subscribe later. 0 bytes = it forgets the old one
// EMSGSIZE = topic and data together are over CYW_NET_TX_BYTES - 4, or the topic is over MQTT_TOPIC_MAX.
// EINVAL = wrong qos, or a topic that is empty or has '+' or '#'
int mqtt_publish(int fd, const char *topic, const void *data, size_t bytes, int qos, bool retain);

// Waits until the broker has everything that was published: with QoS 1 acknowledged, with QoS 0 received
// by its TCP. With cyw_nonblock() -1 and EAGAIN until then
int mqtt_flush(int fd);

typedef struct {
    char topic[MQTT_TOPIC_MAX + 1];
    uint32_t bytes;  // of the data, also if it was too long
    uint8_t qos;     // 0 or 1
    bool retain;     // an old message, it came because of the subscription
    bool again;      // the broker may have sent it before
} mqtt_message_t;

// Waits for a message. Returns the length of its data, which can be 0, and puts a zero byte after it; so size
// must be larger. With QoS 1 this call acknowledges it.
// EMSGSIZE = the message is longer than size - 1, or with its topic longer than CYW_NET_RX_BYTES - 10, or the
// topic is over MQTT_TOPIC_MAX. It is dropped and acknowledged; *message tells about it. The next call gets the
// next one. While nobody calls this, the receive buffer fills and then the broker has to wait
int mqtt_receive(int fd, mqtt_message_t *message, void *data, size_t size);

// ---- Subscriptions ------------------------------------------------------------------------------

// Waits for the answer, also with cyw_nonblock(), at most MQTT_REPLY_MS. It comes behind the messages on their
// way, so receive them first if they could fill the buffer. Returns the QoS that the broker grants, 0 or 1.
//   filter  a topic. "+" stands for one level, "#" at the end for all that follow: "home/+/light", "home/#"
//   qos     highest QoS to receive with, 0 or 1
// EINVAL = malformed filter or wrong qos
int mqtt_subscribe(int fd, const char *filter, int qos);
int mqtt_unsubscribe(int fd, const char *filter);  // the same. Returns 0

#ifdef __cplusplus
}
#endif
