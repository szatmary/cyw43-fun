#include "mqtt_ops.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cyw_mqtt.h"
#include "ops.h"
#if CYW_NET_TLS
#include "cyw_net_chip.h"
#include "cyw_tls.h"
#endif

enum { MOST = 16384, STALL_MS = 20000 };

static mqtt_message_t message;
static uint8_t data[MOST + 1];

static const char *optional(const char *text) {
    return strcmp(text, "-") ? text : NULL;
}

// ---- One call each ------------------------------------------------------------------------------

// host port tls_name client_id user password keep_alive_s persistent [will_topic will_text qos retain]   "-" = none
static void do_open(char **a, int n) {
    mqtt_options_t o = {.tls_name = optional(a[2]), .client_id = optional(a[3]), .user = optional(a[4]),
                        .password = optional(a[5]), .keep_alive_s = ops_number(a[6]), .persistent = ops_number(a[7])};
    if (n > 11) {
        o.will_topic = a[8];
        o.will_data = a[9];
        o.will_bytes = strlen(a[9]);
        o.will_qos = ops_number(a[10]);
        o.will_retain = ops_number(a[11]);
    }
    ops_result(mqtt_open(a[0], ops_number(a[1]), &o));
}

static void do_reconnect(char **a, int n) {
    ops_result(mqtt_reconnect(ops_number(a[0])));
}

static void do_subscribe(char **a, int n) {  // fd filter qos
    ops_result(mqtt_subscribe(ops_number(a[0]), a[1], ops_number(a[2])));
}

static void do_unsubscribe(char **a, int n) {
    ops_result(mqtt_unsubscribe(ops_number(a[0]), a[1]));
}

static void do_publish(char **a, int n) {  // fd topic bytes seed qos retain
    size_t bytes = ops_number(a[2]);
    if (bytes > MOST) {
        ops_fail("USAGE", " too long");
        return;
    }
    ops_pattern(data, bytes, ops_number(a[3]), 0);
    ops_result(mqtt_publish(ops_number(a[0]), a[1], data, bytes, ops_number(a[4]), ops_number(a[5])));
}

static void do_flush(char **a, int n) {
    ops_result(mqtt_flush(ops_number(a[0])));
}

static void do_receive(char **a, int n) {
    message.bytes = 0;
    message.topic[0] = 0;
    int r = mqtt_receive(ops_number(a[0]), &message, data, sizeof data);
    if (r < 0)
        ops_errno(" %lu %s", (unsigned long)message.bytes, message.topic);
    else
        ops_ok("%d %08lx qos=%d retain=%d again=%d %s", r, (unsigned long)ops_crc32(data, r), message.qos, message.retain,
               message.again, message.topic);
}

#if CYW_NET_TLS
static void do_root(char **a, int n) {  // name and key in hex, and the time in seconds
    static tls_root_t root;
    static uint8_t key[NET_KEY_BYTES];
    uint8_t *to[2] = {root.name, key};
    size_t room[2] = {sizeof root.name, sizeof key}, bytes[2] = {0};
    for (int i = 0; i < 2; i++)
        for (unsigned v; bytes[i] < room[i] && sscanf(a[i] + 2 * bytes[i], "%2x", &v) == 1;)
            to[i][bytes[i]++] = v;
    root.key = key;
    root.bytes = bytes[1];
    cyw_tls_roots(&root, 1);
    ops_result(cyw_tls_time(ops_number(a[2])));
}
#endif

// ---- Many messages in both directions -----------------------------------------------------------

// Message number i is "i:" and then letters, up to a length that depends on i. mqtt.py has the same function
static size_t numbered(char *to, uint32_t i, uint32_t most) {
    size_t n = sprintf(to, "%lu:", (unsigned long)i), all = n + i * 37 % most;
    memset(to + n, 'a' + i % 26, all - n);
    return all;
}

// Sends the messages from `out` to `out_end`, and receives from `in` to `in_end` at the same time. It can go on with the
// numbers of its answer after a failure. Old numbers count as doubles; a number that is missing ends it
static void do_exchange(char **a, int n) {  // fd topic qos most out out_end in in_end
    static char text[MOST + 16];
    int fd = ops_number(a[0]), qos = ops_number(a[2]);
    uint32_t most = ops_number(a[3]), out = ops_number(a[4]), out_end = ops_number(a[5]), in = ops_number(a[6]);
    uint32_t in_end = ops_number(a[7]), doubles = 0, last = 0;
    const char *wrong = NULL;
    while (!wrong && (out < out_end || in < in_end)) {
        struct pollfd p = {.fd = fd, .events = (out < out_end ? POLLOUT : 0) | (in < in_end ? POLLIN : 0)};
        int r = cyw_poll(&p, 1, STALL_MS);
        if (!r)
            wrong = "STALL";
        else if (r < 0)
            break;
        else if (p.revents & POLLIN) {
            r = mqtt_receive(fd, &message, data, sizeof data);
            if (r < 0)
                break;
            last = strtoul((char *)data, NULL, 10);
            if (numbered(text, last, most) != (size_t)r || memcmp(text, data, r) || last > in)
                wrong = "DATA";
            else if (last < in)
                doubles++;
            else
                in++;
        } else if (p.revents & POLLOUT) {
            if (mqtt_publish(fd, a[1], text, numbered(text, out, most), qos, false))
                break;
            out++;
        } else {  // POLLHUP
            mqtt_receive(fd, &message, data, sizeof data);
            break;
        }
    }
    const char *format = " out=%lu in=%lu doubles=%lu last=%lu";
    unsigned long v[] = {out, in, doubles, last};
    if (wrong)
        ops_fail(wrong, format, v[0], v[1], v[2], v[3]);
    else if (out < out_end || in < in_end)
        ops_errno(format, v[0], v[1], v[2], v[3]);
    else
        ops_ok(format + 1, v[0], v[1], v[2], v[3]);
}

// ---- Command line -------------------------------------------------------------------------------

static const command_t commands[] = {
    {"open", 8, do_open},
    {"reconnect", 1, do_reconnect},
    {"subscribe", 3, do_subscribe},
    {"unsubscribe", 2, do_unsubscribe},
    {"publish", 6, do_publish},
    {"flush", 1, do_flush},
    {"receive", 1, do_receive},
    {"exchange", 8, do_exchange},
#if CYW_NET_TLS
    {"root", 3, do_root},
#endif
    {NULL, 0, NULL},
};

void mqtt_command(char **word, int count) {
    ops_choose(commands, word, count);
}
