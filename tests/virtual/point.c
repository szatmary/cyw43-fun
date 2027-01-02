// Our own access point for tests/ap_frames_native.py: firmware/wifi/ap.c and what it needs, with the radio and the time of Python
#include <string.h>
#include "ap.h"
#include "mac.h"
#include "off_chip.h"
#include "radio.h"
#include "wpa_parts.h"

typedef struct {
    uint32_t (*us)(void);
    void (*send)(const uint8_t *frame, uint32_t bytes);
    void (*beacon)(const uint8_t *frame, uint32_t bytes);
    void (*key)(uint32_t which, const uint8_t *key, uint32_t number);
    void (*packet)(const uint8_t *from, const uint8_t *content, uint32_t bytes);
    off_chip_t off_chip;
} python_t;

static python_t python;
static uint32_t seen[STATIONS];

uint32_t cyw_time_us(void) {
    return python.us();
}

bool radio_send(uint8_t *f, uint32_t bytes, bool fast) {
    (void)fast;
    python.send(f, bytes);
    return true;
}

void mac_serve(const uint8_t *f, uint32_t bytes, uint32_t tim) {
    (void)tim;
    python.beacon(f, bytes);
}

void mac_station(uint32_t who, const uint8_t address[6]) {
    (void)address;
    seen[who] = python.us();
}

uint32_t mac_seen(uint32_t who) {
    return seen[who];
}

uint64_t mac_clock(void) {
    return python.us();
}

void key(uint32_t which, const uint8_t k[16], uint32_t number) {
    python.key(which, k, number);
}

void key_to_send(uint32_t which) {
    (void)which;
}

void radio_tune(uint32_t channel) {
    (void)channel;
}

void radio_slot(bool is_short) {
    (void)is_short;
}

void mac_rest(bool on) {
    (void)on;
}

bool ap_packet(wmac_frame_t *m, const uint8_t to[6], const uint8_t from[6], uint8_t *content, uint32_t n) {
    (void)m, (void)to;
    python.packet(from, content, n);
    return false;
}

void point_start(const python_t *p, const uint8_t seed[32]) {
    python = *p;
    off_chip_begin(&p->off_chip);
    wpa_seed(seed);
}

bool point_open(const uint8_t address[6], const char *name, const char *password, const uint8_t key[32], uint32_t security) {
    link_open_t o = {.security = security};
    strcpy(o.name, name), strcpy(o.password, password);
    memcpy(o.key, key, 32);
    return ap_open(address, &o, 6);
}

void point_frame(const uint8_t *frame, uint32_t bytes) {
    static wmac_frame_t m;
    memcpy(m.data, frame, bytes);
    m.bytes = bytes, m.dbm = -40, m.opened = 0;
    ap_frame(&m);
}

void point_step(void) {
    ap_step();
}

void point_close(void) {
    ap_close();
}

uint32_t point_stations(uint8_t *to) {
    return ap_stations((uint8_t (*)[6])to);
}
