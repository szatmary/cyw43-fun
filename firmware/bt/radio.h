// SPDX-License-Identifier: MIT
// What the link layer wants from the baseband of the Bluetooth CPU. radio.c does it with the registers, tests/blectl/air.c
// with an air that a test simulates. Times are microseconds of radio_now(), which wraps after 71 minutes.
//
// The hardware sends and receives packets with their preamble, access address, CRC and whitening. It has two packets to
// send, the slots 0 and 1, whose number is the sequence number of the packet. In a connection it answers a packet with a
// good CRC by itself after 150 us: with the slot that the heard packet asks for, and with the acknowledgement of the
// heard one. On an advertising channel it answers with slot 0 as it is.
#pragma once
#include <stdbool.h>
#include <stdint.h>

enum {
    RADIO_MOST = 255,  // bytes of a packet after its header of two
    RADIO_LEAD = 1000, // the receiver is started this long before a packet may come
    RADIO_IFS = 150,   // between the end of a packet and the start of its answer
};

typedef struct {
    uint32_t start;  // of its preamble
    uint8_t header, bytes;
    int8_t dbm;  // how strong, 127 = not known
    uint8_t data[RADIO_MOST];
} radio_heard_t;

static inline uint32_t radio_air_us(uint32_t bytes) {  // 1 Mb/s: preamble, access address, header, data, CRC
    return 8 * (1 + 4 + 2 + bytes + 3);
}

uint32_t radio_now(void);
void radio_wait(uint32_t until);
// channel: 0 to 36 of connections, 37 to 39 for advertising
void radio_tune(uint32_t channel, uint32_t access, uint32_t crc_start);
void radio_fresh(void);  // a connection begins: its packets count from 0, and slot 0 is on its turn
// header: the first byte, and the number of bytes in bits 15:8. In a connection the hardware sets the bits 2 and 3
void radio_slot(uint32_t slot, uint32_t header, const uint8_t *data);
// Sends the slot that is on its turn: 0 on an advertising channel and at the start of a connection, else the one that
// the last heard packet asked for. Then the receiver is on. answers: it answers what it hears, as radio_listen()
void radio_send(bool answers);
// The receiver is on until radio_stop(). answers: a good packet is answered, and after the answer the receiver is on again
void radio_listen(bool answers);
// Waits for a packet with a good CRC that starts before `until`, and for its end. With `answers` the answer follows
// unless radio_stop() comes within 150 us; radio_slot() may still change it in that time
bool radio_hear(uint32_t until, radio_heard_t *heard);
bool radio_sent(uint32_t until);  // waits until the packet of radio_send() or an answer is out
void radio_stop(void);
void radio_aes(const uint8_t key[16], const uint8_t from[16], uint8_t to[16]);  // one block of AES-128, bytes as in FIPS 197
uint32_t radio_random(void);
