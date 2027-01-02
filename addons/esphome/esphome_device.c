// SPDX-License-Identifier: MIT
#include "esphome_device.h"
#include <stddef.h>
#include <string.h>

enum { TEXTS = 4 };  // name, unit, device class, icon
enum { MODE_ON_OFF = 1, MODE_BRIGHTNESS = 3, MODE_RGB = 35 };  // ColorMode
enum { ONE = 0x3f800000 };                                     // 1.0f

// ---- Entities -----------------------------------------------------------------------------------

// The setup comes from the other processor: each text must end in its place
static bool sound(const esphome_setup_t *s) {
    return memchr(s->name, 0, sizeof s->name) && memchr(s->friendly_name, 0, sizeof s->friendly_name) &&
           memchr(s->model, 0, sizeof s->model) && memchr(s->version, 0, sizeof s->version);
}

bool esphome_device_open(esphome_device_t *d, const esphome_setup_t *setup, uint8_t *ring, uint32_t ring_size,
                         uint32_t ring_at) {
    if (!sound(setup))
        return false;
    memset(d, 0, sizeof *d);
    d->is = *setup;
    d->ring = ring;
    d->ring_size = ring_size;
    d->ring_in = d->ring_out = ring_at;
    return true;
}

static uint32_t key_of(uint32_t type, const char *name) {  // FNV-1a
    uint32_t h = (2166136261u ^ type) * 16777619u;
    for (; *name; name++)
        h = (h ^ (uint8_t)*name) * 16777619u;
    return h ? h : 1;
}

static const char *text_of(const esphome_device_t *d, const esphome_entity_rec_t *e, int which) {
    const char *t = d->text + e->texts;
    while (which--)
        t += strlen(t) + 1;
    return t;
}

static uint32_t bits(float f) {
    uint32_t b;
    memcpy(&b, &f, sizeof b);
    return b;
}

int esphome_device_add(esphome_device_t *d, const esphome_entity_setup_t *s) {
    uint32_t n = 0;
    for (int i = 0; i < TEXTS; i++) {
        const char *end = memchr(s->texts + n, 0, sizeof s->texts - n);
        if (!end || (!i && (!*s->texts || end - s->texts > ESPHOME_NAME_MAX)))
            return -2;
        n = end + 1 - s->texts;
    }
    uint32_t more = s->type == ESPHOME_TEXT_SENSOR ? ESPHOME_TEXT_MAX + 1 : 0;
    if (d->count == ESPHOME_ENTITIES || n + more > sizeof d->text - d->text_used)
        return -1;
    uint32_t key = key_of(s->type, s->texts);
    for (uint32_t i = 0; i < d->count; i++)
        if (d->entities[i].key == key)
            return -2;
    if (s->type >= ESPHOME_TYPES)
        return -2;
    d->entities[d->count] = (esphome_entity_rec_t){
        .key = key, .type = s->type, .decimals = s->decimals, .state_class = s->state_class, .category = s->category,
        .light = s->light, .min = bits(s->min), .max = bits(s->max), .step = bits(s->step), .texts = d->text_used,
        .state_text = d->text_used + n};
    memcpy(d->text + d->text_used, s->texts, n);
    d->text_used += n + more;
    return d->count++;
}

bool esphome_device_state(esphome_device_t *d, uint32_t entity, const void *data, uint32_t bytes) {
    if (entity >= d->count || d->entities[entity].type == ESPHOME_BUTTON)
        return false;
    esphome_entity_rec_t *e = &d->entities[entity];
    if (e->type == ESPHOME_TEXT_SENSOR) {
        if (bytes > ESPHOME_TEXT_MAX)
            return false;
        memcpy(d->text + e->state_text, data, bytes);
        d->text[e->state_text + bytes] = 0;
    } else {
        esphome_state_t s;
        if (bytes != sizeof s)
            return false;
        memcpy(&s, data, sizeof s);
        e->on = s.on;
        e->value = bits(s.value);
        e->red = bits(s.red);
        e->green = bits(s.green);
        e->blue = bits(s.blue);
    }
    e->known = true;
    return true;
}

uint32_t esphome_device_time(esphome_device_t *d, uint32_t now_ms) {
    if (!d->time)
        return 0;
    uint32_t seconds = (now_ms - d->time_at) / 1000;  // right also after the clock of the chip has run over
    d->time += seconds;
    d->time_at += seconds * 1000;
    return d->time;
}

// ---- To the clients -----------------------------------------------------------------------------

void esphome_mac_text(const esphome_device_t *d, char to[18], const char *digits, const char *between) {
    char *p = to;
    for (int i = 0; i < 6; i++) {
        *p++ = digits[d->is.mac[i] >> 4];
        *p++ = digits[d->is.mac[i] & 15];
        if (*between && i < 5)
            *p++ = *between;
    }
    *p = 0;
}

uint32_t esphome_write_info(const esphome_device_t *d, pb_out_t *o) {
    char mac[18], project[sizeof "cyw43-fun." + ESPHOME_MODEL_MAX] = "cyw43-fun.";
    esphome_mac_text(d, mac, "0123456789ABCDEF", ":");
    strcat(project, d->is.model);  // Home Assistant shows what is before the dot as the manufacturer
    pb_text(o, 2, d->is.name);
    pb_text(o, 3, mac);
    pb_text(o, 4, "cyw43-fun");  // version of ESPHome. This is none, see README.md
    pb_text(o, 6, d->is.model);
    pb_text(o, 8, project);
    pb_text(o, 9, d->is.version);
    pb_text(o, 12, "cyw43-fun");
    pb_text(o, 13, d->is.friendly_name);
    pb_number(o, 19, d->is.encrypted);
    return API_INFO_REPLY;
}

// Clients before 2026 need it for the unique id. Later ones make it in the same way from the name, see object_id.py
// of aioesphomeapi: small letters, and _ for each character that is not a letter, digit, - or _
static void write_object_id(pb_out_t *o, const char *name) {
    char id[ESPHOME_NAME_MAX + 1];
    uint32_t n = 0;
    for (; *name; name++) {
        char c = *name;
        if ((c & 0xc0) == 0x80)
            continue;  // the rest of a character
        if (c >= 'A' && c <= 'Z')
            c += 'a' - 'A';
        bool keep = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
        id[n++] = keep ? c : '_';
    }
    pb_bytes(o, 1, id, n);
}

static uint32_t mode_of(const esphome_entity_rec_t *e) {
    return e->light == ESPHOME_COLOR ? MODE_RGB : e->light == ESPHOME_DIMMABLE ? MODE_BRIGHTNESS : MODE_ON_OFF;
}

// The fields have other numbers in each message. 0 = the message does not have it
static const struct {
    uint8_t list, state, icon, category, class, unit, missing;
} numbers[ESPHOME_TYPES] = {
    [ESPHOME_BINARY_SENSOR] = {12, 21, 8, 9, 5, 0, 3}, [ESPHOME_SENSOR] = {16, 25, 5, 13, 9, 6, 3},
    [ESPHOME_SWITCH] = {17, 26, 5, 8, 9, 0, 4},        [ESPHOME_LIGHT] = {15, 24, 14, 15, 0, 0, 0},
    [ESPHOME_BUTTON] = {61, 0, 5, 7, 8, 0, 0},         [ESPHOME_NUMBER] = {49, 50, 5, 10, 13, 11, 3},
    [ESPHOME_TEXT_SENSOR] = {18, 27, 5, 7, 8, 0, 3},
};

uint32_t esphome_write_entity(const esphome_device_t *d, uint32_t entity, pb_out_t *o) {
    const esphome_entity_rec_t *e = &d->entities[entity];
    write_object_id(o, text_of(d, e, 0));
    pb_fixed(o, 2, e->key);
    pb_text(o, 3, text_of(d, e, 0));
    if (numbers[e->type].unit)
        pb_text(o, numbers[e->type].unit, text_of(d, e, 1));
    if (numbers[e->type].class)
        pb_text(o, numbers[e->type].class, text_of(d, e, 2));
    pb_text(o, numbers[e->type].icon, text_of(d, e, 3));
    pb_number(o, numbers[e->type].category, e->category);
    if (e->type == ESPHOME_SENSOR) {
        pb_number(o, 7, e->decimals);
        pb_number(o, 10, e->state_class);
    } else if (e->type == ESPHOME_NUMBER) {
        pb_fixed(o, 6, e->min);
        pb_fixed(o, 7, e->max);
        pb_fixed(o, 8, e->step);
    } else if (e->type == ESPHOME_LIGHT) {
        uint8_t mode = mode_of(e);
        pb_bytes(o, 12, &mode, 1);  // a list with one number
    }
    return numbers[e->type].list;
}

uint32_t esphome_write_state(const esphome_device_t *d, uint32_t entity, pb_out_t *o) {
    const esphome_entity_rec_t *e = &d->entities[entity];
    if (e->type == ESPHOME_BUTTON || (e->type == ESPHOME_LIGHT && !e->known))
        return 0;
    pb_fixed(o, 1, e->key);
    if (!e->known)
        pb_number(o, numbers[e->type].missing, 1);
    else if (e->type == ESPHOME_TEXT_SENSOR)
        pb_text(o, 2, d->text + e->state_text);
    else if (e->type == ESPHOME_SENSOR || e->type == ESPHOME_NUMBER)
        pb_fixed(o, 2, e->value);
    else
        pb_number(o, 2, e->on);
    if (e->type == ESPHOME_LIGHT) {
        pb_number(o, 11, mode_of(e));
        pb_fixed(o, 3, e->value);
        if (e->light == ESPHOME_COLOR) {
            pb_fixed(o, 4, e->red);
            pb_fixed(o, 5, e->green);
            pb_fixed(o, 6, e->blue);
            pb_fixed(o, 10, ONE);  // the colors are complete without a factor
        }
    }
    return numbers[e->type].state;
}

// ---- From the clients ---------------------------------------------------------------------------

static float number(uint32_t b) {
    float f;
    memcpy(&f, &b, sizeof f);
    return f;
}

static int32_t order(uint32_t float_bits) {  // floats in their order as integers, without calculating
    return float_bits >> 31 ? (int32_t)(0x80000000u - float_bits) : (int32_t)float_bits;
}

static bool within(uint32_t v, uint32_t min, uint32_t max) {
    bool nan = (v & 0x7fffffff) > 0x7f800000;
    return !nan && order(v) >= order(min) && order(v) <= order(max);
}

static void push(esphome_device_t *d, const esphome_command_t *c) {
    uint32_t at = d->ring_in % d->ring_size, first = d->ring_size - at;
    if (first > sizeof *c)
        first = sizeof *c;
    memcpy(d->ring + at, c, first);
    memcpy(d->ring, (const uint8_t *)c + first, sizeof *c - first);
    d->ring_in += sizeof *c;
}

static esphome_entity_rec_t *find(esphome_device_t *d, uint32_t key, uint32_t type) {
    for (uint32_t i = 0; i < d->count; i++)
        if (d->entities[i].key == key && d->entities[i].type == type)
            return &d->entities[i];
    return NULL;
}

// LightCommandRequest: fields 2 to 27. A value counts only if the has_ field before it is set
static bool light_command(const esphome_entity_rec_t *e, const uint32_t f[28], esphome_command_t *c) {
    c->has = (f[2] ? ESPHOME_HAS_ON : 0) | (f[14] ? ESPHOME_HAS_TRANSITION : 0);
    c->state.on = f[3];
    c->transition_ms = f[15];
    if (f[4] && e->light != ESPHOME_ON_OFF) {
        c->has |= ESPHOME_HAS_VALUE;
        c->state.value = number(f[5]);
        if (!within(f[5], 0, ONE))
            return false;
    }
    if (f[6] && e->light == ESPHOME_COLOR) {
        uint32_t factor = f[20] ? f[21] : ONE;
        c->has |= ESPHOME_HAS_COLOR;
        c->state.red = number(f[7]);
        c->state.green = number(f[8]);
        c->state.blue = number(f[9]);
        c->color_brightness = number(factor);
        if (!within(f[7], 0, ONE) || !within(f[8], 0, ONE) || !within(f[9], 0, ONE) || !within(factor, 0, ONE))
            return false;
    }
    return c->has;
}

void esphome_read_command(esphome_device_t *d, uint32_t message, pb_in_t *in) {
    uint32_t f[28] = {0};
    pb_field_t p;
    while (pb_next(in, &p))
        if (p.number < 28 && !p.data)
            f[p.number] = p.value;
    uint32_t type = message == API_LIGHT    ? ESPHOME_LIGHT
                    : message == API_SWITCH ? ESPHOME_SWITCH
                    : message == API_NUMBER ? ESPHOME_NUMBER
                    : message == API_BUTTON ? ESPHOME_BUTTON
                                            : ESPHOME_TYPES;
    const esphome_entity_rec_t *e = find(d, f[1], type);
    if (in->bad || !e)
        return;
    esphome_command_t c = {.entity = e - d->entities};
    bool good = true;
    switch (type) {
    case ESPHOME_LIGHT:
        good = light_command(e, f, &c);
        break;
    case ESPHOME_SWITCH:
        c.has = ESPHOME_HAS_ON;
        c.state.on = f[2];
        break;
    case ESPHOME_NUMBER:
        c.has = ESPHOME_HAS_VALUE;
        c.state.value = number(f[2]);
        good = within(f[2], e->min, e->max);
        break;
    case ESPHOME_BUTTON:
        c.has = ESPHOME_PRESSED;
        break;
    }
    if (good)
        push(d, &c);
}
