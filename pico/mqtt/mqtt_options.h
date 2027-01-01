// SPDX-License-Identifier: MIT
// Options of mqtt_open() in cyw_mqtt.h. Apart from it, so that mqtt_args.c needs no sockets.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "../tls/tls_verify.h"

// Everything 0 is a good start
typedef struct {
    const char *client_id;  // NULL = made from the MAC address. Two clients with the same one throw each other out
    const char *user, *password;  // NULL = none. A password needs a user
    uint16_t keep_alive_s;  // the broker notices after 1.5 times this that we are gone. 0 = 60
    bool persistent;        // the broker keeps subscriptions, and messages with QoS 1, while we are away
    const char *will_topic;  // the broker publishes this when the connection ends without cyw_closesocket()
    const void *will_data;
    size_t will_bytes;
    int will_qos;  // 0 or 1
    bool will_retain;
    const char *tls_name;  // not NULL = with TLS, often at port 8883. The name in the broker's certificate, usually
                           // that of the host. Needs the CMake option CYW_NET_TLS, without it ENOPROTOOPT
    cyw_tls_verify_t tls_verify;  // not NULL = the program decides about the broker, see cyw_tls_on_verify(). Also in
    void *tls_arg;                // mqtt_reconnect(). Without tls_name EINVAL
} mqtt_options_t;
