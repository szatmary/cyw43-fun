// SPDX-License-Identifier: MIT
// MQTT on the Pico: checks the arguments and hands records to the chip, see mqtt_record.h and ../chip/mqtt.c.
#include <stdio.h>
#include <string.h>
#include "../socket.h"
#include "cyw_mqtt.h"
#include "mqtt_args.h"

static int close_with(int fd, int e) {
    cyw_closesocket(fd);
    return net_fail(e);
}

static int check(int fd) {
    return net_valid(fd) && net_fds[fd].records == NET_MQTT ? 0 : net_fail(EBADF);
}

static int over(const net_status_t *s) {
    return net_fail(s->error ? net_errno(s->error) : ENOTCONN);
}

static void put(int fd, const void *data, uint32_t bytes) {
    net_ring_write(fd, net_fds[fd].tx_in, data, bytes);
    net_fds[fd].tx_in += bytes;
}

// ---- Connection ---------------------------------------------------------------------------------

// 1 = the broker has accepted and knows the subscriptions, 0 = accepted
static int wait_connected(int fd) {
    for (net_wait_t w = net_wait_begin(0);;) {
        net_status_t s;
        if (net_look(fd, &s))
            return -1;
        if (s.state == NET_CONNECTED && s.head)
            return s.head - 1;
        if (s.state == NET_ENDED)
            return over(&s);
        if (net_fds[fd].nonblocking)
            return net_fail(EINPROGRESS);
        if (net_wait_more(&w, ETIMEDOUT))
            return -1;
    }
}

int mqtt_open(const char *host, uint16_t port, const mqtt_options_t *options) {
    mqtt_setup_t setup;
    const void *texts[MQTT_TEXTS];
    cyw_net_info_t info;
    char id[17];
    uint32_t ip, all = 0;
    if (cyw_net_info(&info))
        return -1;
    const uint8_t *m = info.mac;
    snprintf(id, sizeof id, "cyw-%02x%02x%02x%02x%02x%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
    int r = 0, e = mqtt_options_check(options, id, &setup, texts);
    for (int i = 0; i < MQTT_TEXTS && !e; i++)
        all += setup.texts[i];
    if (e || all > CYW_NET_TX_BYTES)
        return net_fail(e ? e : EMSGSIZE);
    if (cyw_resolve(host, &ip))
        return -1;
    int fd = cyw_socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    if (options && options->tls_name &&
        cyw_setsockopt(fd, SOL_TLS, TLS_HOSTNAME, options->tls_name, strlen(options->tls_name)))
        return close_with(fd, errno);
    for (int i = 0; i < MQTT_TEXTS; i++)
        put(fd, texts[i], setup.texts[i]);
    if (net_tell(fd))
        return close_with(fd, errno);
    e = cyw_net_chip_mqtt_open(fd, ip, port, &setup, &r);
    if (net_outcome(e, r) < 0)
        return close_with(fd, errno);
    net_fds[fd].records = NET_MQTT;
    return wait_connected(fd) < 0 ? close_with(fd, errno) : fd;
}

int mqtt_reconnect(int fd) {
    if (check(fd))
        return -1;
    if (!net_fds[fd].reconnects) {
        net_status_t s;
        if (net_look(fd, &s))
            return -1;
        if (s.state != NET_ENDED)
            return net_fail(EISCONN);
        net_fds[fd].rx_out = s.rx_in;
        int r = 0;
        if (net_tell(fd) || net_outcome(cyw_net_chip_mqtt_again(fd, &r), r) < 0)
            return -1;
        net_fds[fd].reconnects = true;
    }
    int r = wait_connected(fd);
    if (r >= 0 || errno != EINPROGRESS)
        net_fds[fd].reconnects = false;
    return r;
}

// ---- Messages -----------------------------------------------------------------------------------

static int send_record(int fd, mqtt_record_t r, const char *topic, const void *data) {
    uint32_t topic_bytes = r.topic & MQTT_TOPIC_BYTES;
    uint32_t data_bytes = r.topic & (MQTT_SUBSCRIBE | MQTT_UNSUBSCRIBE) ? 0 : r.bytes;
    uint32_t all = sizeof r + topic_bytes + data_bytes;
    for (net_wait_t w = net_wait_begin(net_fds[fd].tx_timeout_ms);;) {
        net_status_t s;
        if (net_look(fd, &s))
            return -1;
        if (s.state != NET_CONNECTED || !s.head)
            return over(&s);
        if (all <= CYW_NET_TX_BYTES - (net_fds[fd].tx_in - s.tx_out))
            break;
        if (net_fds[fd].nonblocking)
            return net_fail(EAGAIN);
        if (net_wait_more(&w, EAGAIN))
            return -1;
    }
    put(fd, &r, sizeof r);
    put(fd, topic, topic_bytes);
    put(fd, data, data_bytes);
    return net_tell(fd);
}

int mqtt_publish(int fd, const char *topic, const void *data, size_t bytes, int qos, bool retain) {
    if (check(fd))
        return -1;
    int e = mqtt_topic_check(topic);
    if (e || qos < 0 || qos > 1)
        return net_fail(e ? e : EINVAL);
    size_t topic_bytes = strlen(topic);
    if (bytes > CYW_NET_TX_BYTES - sizeof(mqtt_record_t) - topic_bytes)
        return net_fail(EMSGSIZE);
    mqtt_record_t r = {topic_bytes | (qos ? MQTT_QOS1 : 0) | (retain ? MQTT_RETAIN : 0), bytes};
    return send_record(fd, r, topic, data);
}

int mqtt_flush(int fd) {
    if (check(fd))
        return -1;
    for (net_wait_t w = net_wait_begin(net_fds[fd].tx_timeout_ms);;) {
        net_status_t s;
        if (net_look(fd, &s))
            return -1;
        if (s.tx_out == net_fds[fd].tx_in)
            return 0;
        if (s.state != NET_CONNECTED)
            return over(&s);
        if (net_fds[fd].nonblocking)
            return net_fail(EAGAIN);
        if (net_wait_more(&w, EAGAIN))
            return -1;
    }
}

// The next record is there as a whole
static int read_message(int fd, mqtt_message_t *m, uint8_t *data, size_t size) {
    mqtt_record_t r;
    uint32_t at = net_fds[fd].rx_out;
    net_ring_read(fd, at, &r, sizeof r);
    at += sizeof r;
    uint32_t topic = r.topic & MQTT_TOPIC_BYTES, bytes = r.bytes;
    bool big = r.topic & MQTT_TOO_BIG;
    net_ring_read(fd, at, m->topic, topic);
    m->topic[topic] = 0;
    at += topic + (r.topic & MQTT_QOS1 ? 2 : 0);
    if (big)
        net_ring_read(fd, at, &bytes, sizeof bytes);
    m->bytes = bytes;
    m->qos = !!(r.topic & MQTT_QOS1);
    m->retain = r.topic & MQTT_RETAIN;
    m->again = r.topic & MQTT_AGAIN;
    big |= bytes >= size;
    if (!big) {
        net_ring_read(fd, at, data, bytes);
        data[bytes] = 0;
    }
    net_fds[fd].rx_out = at + r.bytes;
    if (net_tell(fd))
        return -1;
    return big ? net_fail(EMSGSIZE) : (int)bytes;
}

int mqtt_receive(int fd, mqtt_message_t *message, void *data, size_t size) {
    if (check(fd))
        return -1;
    for (net_wait_t w = net_wait_begin(net_fds[fd].rx_timeout_ms);;) {
        net_status_t s;
        if (net_look(fd, &s))
            return -1;
        if (s.rx_in != net_fds[fd].rx_out)
            return read_message(fd, message, data, size);
        if (s.state != NET_CONNECTED)
            return over(&s);
        if (net_fds[fd].nonblocking)
            return net_fail(EAGAIN);
        if (net_wait_more(&w, EAGAIN))
            return -1;
    }
}

// ---- Subscriptions ------------------------------------------------------------------------------

static int ask(int fd, const char *filter, int flags) {
    static uint16_t last;
    if (check(fd))
        return -1;
    int e = mqtt_filter_check(filter);
    if (e)
        return net_fail(e);
    if (!++last)
        last = 1;
    if (send_record(fd, (mqtt_record_t){strlen(filter) | flags, last}, filter, NULL))
        return -1;
    for (net_wait_t w = net_wait_begin(MQTT_REPLY_MS);;) {
        net_status_t s;
        if (net_look(fd, &s))
            return -1;
        if (s.reply >> 16 == last) {
            int answer = s.reply & 0xffff;
            return answer > 1 ? net_fail(EACCES) : answer;
        }
        if (s.state != NET_CONNECTED)
            return over(&s);
        if (net_wait_more(&w, ETIMEDOUT))
            return -1;
    }
}

int mqtt_subscribe(int fd, const char *filter, int qos) {
    return qos < 0 || qos > 1 ? net_fail(EINVAL) : ask(fd, filter, MQTT_SUBSCRIBE | (qos ? MQTT_QOS1 : 0));
}

int mqtt_unsubscribe(int fd, const char *filter) {
    return ask(fd, filter, MQTT_UNSUBSCRIBE) < 0 ? -1 : 0;
}
