// A station for tests/virtual_native.py: firmware/wifi as in the chip, with the radio, AES and SHA-1 of Python, and the TCP/IP
// endpoint of tests/tcpip above it.
#include <stdio.h>
#include <string.h>
#include "ccmp.h"
#include "join.h"
#include "mac.h"
#include "off_chip.h"
#include "radio.h"
#include "wpa.h"
#include "wpa_parts.h"

typedef struct {
    uint32_t (*us)(void);
    void (*tune)(uint32_t channel);
    void (*send)(const uint8_t *frame, uint32_t bytes);
    void (*key)(uint32_t which, const uint8_t *key, uint32_t number);
    void (*key_to_send)(uint32_t which);
    void (*link)(bool up);
    void (*packet)(const uint8_t *ethernet, uint32_t bytes);
    off_chip_t off_chip;
} python_t;

static python_t python;

uint32_t cyw_time_us(void) {
    return python.us();
}

void radio_tune(uint32_t channel) {
    python.tune(channel);
}

void radio_visit(uint32_t channel, bool away) {
    (void)away;
    python.tune(channel);
}

void radio_slot(bool is_short) {
    (void)is_short;
}

void radio_doze(uint32_t number, uint32_t interval) {
    (void)number, (void)interval;
}

void radio_doze_group(bool more) {
    (void)more;
}

doze_wish_t radio_doze_wish(void) {  // this one never sleeps by itself
    return DOZE_NOTHING;
}

static bool asleep;  // the last frame said so. Here each one arrives

bool radio_asleep(void) {
    return asleep;
}

uint32_t radio_waiting(void) {
    return 0;
}

uint32_t radio_lost(void) {
    return 0;
}

void radio_join(const uint8_t address[6], uint32_t rates) {
    (void)address, (void)rates;
}

bool radio_send(uint8_t *f, uint32_t bytes, bool fast) {
    (void)fast;
    static uint16_t number;
    number += 16;
    memcpy(f + 22, &number, 2);
    asleep = f[1] & SLEEPS;
    python.send(f, bytes);
    return true;
}

void key(uint32_t which, const uint8_t k[16], uint32_t number) {
    python.key(which, k, number);
}

void key_to_send(uint32_t which) {
    python.key_to_send(which);
}

void join_moved(void) {
}

void join_link(bool up) {
    python.link(up);
}

bool join_packet(wmac_frame_t *m, uint8_t *content, uint32_t bytes) {
    uint8_t ethernet[WMAC_MOST];
    memcpy(ethernet, m->data + 4, 6), memcpy(ethernet + 6, m->data + 16, 6);
    memcpy(ethernet + 12, content + 6, bytes - 6);
    python.packet(ethernet, bytes + 6);
    return false;
}

void station_join(const char *name, const char *password) {
    join_leave();  // as radio_enter() in link.c: it also begins the search anew
    join_network(name, password);
}

void station_start(const python_t *p, const uint8_t address[6], const uint8_t seed[32], const char *name, const char *password) {
    python = *p;
    off_chip_begin(&p->off_chip);
    join_begin(address);
    wpa_seed(seed);
    station_join(name, password);
}

void station_frame(const uint8_t *frame, uint32_t bytes, uint32_t opened) {
    static wmac_frame_t m;
    memcpy(m.data, frame, bytes);
    m.bytes = bytes, m.dbm = -40, m.opened = opened;
    join_frame(&m);
}

bool station_send(const uint8_t *ethernet, uint32_t bytes) {
    uint8_t content[WMAC_MOST] = {0xaa, 0xaa, 3};
    memcpy(content + 6, ethernet + 12, bytes - 12);
    return join_send(ethernet, content, bytes - 6);
}
