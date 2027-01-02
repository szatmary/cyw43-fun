// SPDX-License-Identifier: MIT
// The link layer of firmware/bt on a PC: its radio is a table of functions of tests/blectl/sim.py, which simulates the air.
#include "../../firmware/bt/hci.h"
#include "../../firmware/bt/ll.h"
#include "../../firmware/bt/radio.h"

typedef struct {
    uint32_t (*now)(void);
    void (*wait)(uint32_t until);
    void (*tune)(uint32_t channel, uint32_t access, uint32_t crc);
    void (*fresh)(void);
    void (*slot)(uint32_t slot, uint32_t header, const uint8_t *data);
    void (*send)(int answers);
    void (*listen)(int answers);
    int (*hear)(uint32_t until, radio_heard_t *heard);
    int (*sent)(uint32_t until);
    void (*stop)(void);
    void (*aes)(const uint8_t *key, const uint8_t *from, uint8_t *to);
    uint32_t (*random)(void);
    void (*idle)(uint32_t until);  // nothing to do until then, or until the host has sent something
} air_t;

static air_t air;

uint32_t radio_now(void) { return air.now(); }
void radio_wait(uint32_t until) { air.wait(until); }
void radio_tune(uint32_t channel, uint32_t access, uint32_t crc) { air.tune(channel, access, crc); }
void radio_fresh(void) { air.fresh(); }
void radio_slot(uint32_t slot, uint32_t header, const uint8_t *data) { air.slot(slot, header, data); }
void radio_send(bool answers) { air.send(answers); }
void radio_listen(bool answers) { air.listen(answers); }
bool radio_hear(uint32_t until, radio_heard_t *heard) { return air.hear(until, heard); }
bool radio_sent(uint32_t until) { return air.sent(until); }
void radio_stop(void) { air.stop(); }
void radio_aes(const uint8_t key[16], const uint8_t from[16], uint8_t to[16]) { air.aes(key, from, to); }
uint32_t radio_random(void) { return air.random(); }

void air_set(const air_t *a) {
    air = *a;
}

void air_run(void *rings, const uint8_t address[6]) {
    hci_start(rings, address);
    for (;;) {
        hci_step();
        ll_step();
        air.idle(ll_next());
    }
}
