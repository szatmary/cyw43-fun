// SPDX-License-Identifier: MIT
#include "esphome_args.h"
#include <string.h>

static int copy(char *to, size_t size, const char *from) {
    size_t n = strlen(from);
    if (!n)
        return EINVAL;
    if (n >= size)
        return EMSGSIZE;
    memcpy(to, from, n + 1);
    return 0;
}

static bool valid_name(const char *name) {
    size_t n = strspn(name, "abcdefghijklmnopqrstuvwxyz0123456789-");
    return !name[n] && n && name[0] != '-' && name[n - 1] != '-';
}

static int digit_of(char c) {
    static const char digits[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const char *at = c ? strchr(digits, c) : NULL;
    return at ? at - digits : -1;
}

static int read_key(uint8_t to[32], const char *text) {  // 43 digits and "="
    uint32_t bits = 0;
    if (strlen(text) != 44 || text[43] != '=')
        return EINVAL;
    for (int i = 0, n = 0; i < 43; i++) {
        int d = digit_of(text[i]);
        if (d < 0)
            return EINVAL;
        bits = bits << 6 | d;
        if (i % 4)
            to[n++] = bits >> (6 - 2 * (i % 4));
    }
    return bits & 3 ? EINVAL : 0;  // the last digit has two bits too many
}

int esphome_pack_device(esphome_setup_t *to, const esphome_device_info_t *from) {
    memset(to, 0, sizeof *to);
    const char *model = from->model ? from->model : "Pico W";
    if (!from->name || !valid_name(from->name) || strchr(model, '.') || !from->key == !from->plain)
        return EINVAL;
    to->port = from->port ? from->port : ESPHOME_PORT;
    to->encrypted = from->key;
    int e = copy(to->name, sizeof to->name, from->name);
    e = e ? e : copy(to->friendly_name, sizeof to->friendly_name, from->friendly_name ? from->friendly_name : from->name);
    e = e ? e : copy(to->model, sizeof to->model, model);
    e = e ? e : copy(to->version, sizeof to->version, from->version ? from->version : "1");
    return e ? e : from->key ? read_key(to->key, from->key) : 0;
}

int esphome_pack_entity(esphome_entity_setup_t *to, const esphome_entity_t *from) {
    const char *texts[] = {from->name, from->unit, from->device_class, from->icon};
    size_t at = 0;
    if (from->type >= ESPHOME_TYPES || !from->name || !*from->name || from->light > ESPHOME_COLOR ||
        from->category > ESPHOME_DIAGNOSTIC || from->state_class > ESPHOME_TOTAL)
        return EINVAL;
    if (from->type == ESPHOME_NUMBER && !(from->min < from->max && from->step > 0))
        return EINVAL;
    if (strlen(from->name) > ESPHOME_NAME_MAX)
        return EMSGSIZE;
    *to = (esphome_entity_setup_t){.type = from->type, .decimals = from->decimals, .state_class = from->state_class,
                                   .category = from->category, .light = from->light, .min = from->min, .max = from->max,
                                   .step = from->step};
    for (int i = 0; i < 4; i++) {
        const char *t = texts[i] ? texts[i] : "";
        size_t n = strlen(t) + 1;
        if (n > sizeof to->texts - at)
            return EMSGSIZE;
        memcpy(to->texts + at, t, n);
        at += n;
    }
    return 0;
}

void esphome_light_apply(esphome_state_t *light, const esphome_command_t *c) {
    if (c->has & ESPHOME_HAS_ON)
        light->on = c->state.on;
    if (c->has & ESPHOME_HAS_VALUE)
        light->value = c->state.value;
    if (c->has & ESPHOME_HAS_COLOR) {
        light->red = c->state.red * c->color_brightness;
        light->green = c->state.green * c->color_brightness;
        light->blue = c->state.blue * c->color_brightness;
    }
}
