// SPDX-License-Identifier: MIT
#include "mqtt_args.h"
#include <errno.h>
#include <string.h>
#include "mqtt_config.h"

static int length_check(const char *text) {
    size_t n = text ? strlen(text) : 0;
    return !n ? EINVAL : n > MQTT_TOPIC_MAX ? EMSGSIZE : 0;
}

int mqtt_topic_check(const char *topic) {
    int e = length_check(topic);
    return e ? e : strpbrk(topic, "+#") ? EINVAL : 0;
}

int mqtt_filter_check(const char *filter) {
    int e = length_check(filter);
    for (const char *p = filter; !e && *p; p++) {
        bool alone = (p == filter || p[-1] == '/') && (!p[1] || (*p == '+' && p[1] == '/'));
        if ((*p == '+' || *p == '#') && !alone)
            e = EINVAL;
    }
    return e;
}

int mqtt_options_check(const mqtt_options_t *options, const char *client_id, mqtt_setup_t *setup,
                       const void *texts[MQTT_TEXTS]) {
    static const mqtt_options_t none;
    const mqtt_options_t *o = options ? options : &none;
    if (o->will_qos < 0 || o->will_qos > 1 || (o->password && !o->user) || (o->will_bytes && !o->will_data))
        return EINVAL;
    if (!o->will_topic && (o->will_bytes || o->will_qos || o->will_retain))
        return EINVAL;
    int e = o->will_topic ? mqtt_topic_check(o->will_topic) : 0;
    if (e)
        return e;
    *setup = (mqtt_setup_t){
        .keep_alive_s = o->keep_alive_s ? o->keep_alive_s : 60,
        .has = !!o->user << MQTT_USER | !!o->password << MQTT_PASSWORD | !!o->will_topic << MQTT_WILL_TOPIC,
        .will_qos = o->will_qos,
        .will_retain = o->will_retain,
        .clean = !o->persistent,
    };
    texts[MQTT_CLIENT_ID] = o->client_id ? o->client_id : client_id;
    texts[MQTT_WILL_TOPIC] = o->will_topic;
    texts[MQTT_WILL_DATA] = o->will_data;
    texts[MQTT_USER] = o->user;
    texts[MQTT_PASSWORD] = o->password;
    size_t sum = 0;
    for (int i = 0; i < MQTT_TEXTS; i++) {
        size_t n = i == MQTT_WILL_DATA ? o->will_bytes : texts[i] ? strlen(texts[i]) : 0;
        if (n > MQTT_CONNECT_MAX)
            return EMSGSIZE;
        setup->texts[i] = n;
        sum += n;
    }
    enum { AROUND = 25 };  // the header of CONNECT, and the length of each text
    return sum > MQTT_CONNECT_MAX - AROUND ? EMSGSIZE : !setup->texts[MQTT_CLIENT_ID] && !setup->clean ? EINVAL : 0;
}
