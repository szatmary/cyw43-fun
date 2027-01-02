// SPDX-License-Identifier: MIT
// Random packets from the air and random commands of a host for the link layer of firmware/bt: random [rounds [seed]]
// Built with the sanitizers, see tests/blectl_native.py. The radio here hears what the dice say: requests to connect that
// are mostly good, packets of a connection of every kind and length, with and without sense. The host asks for anything.
// Nothing is checked but that the program stays within its memory and its rules of C, and that it never stops.
#include <stdio.h>
#include <stdlib.h>
#include "../../firmware/bt/hci.h"
#include "../../firmware/bt/ll.h"
#include "../../firmware/bt/radio.h"

enum { RING = 0x1000 };
static struct {
    uint8_t down[RING], up[RING];
    uint32_t down_in, down_out, up_in, up_out;
} rings;
static uint64_t dice = 1;
static uint32_t now, channel, connections, packets, spoken_to;
static const uint8_t address[6] = {1, 2, 3, 4, 5, 6};

static uint32_t roll(uint32_t below) {
    dice = dice * 6364136223846793005ull + 1442695040888963407ull;
    return (dice >> 33) % below;
}

uint32_t radio_now(void) { return now += 1 + roll(4); }
void radio_wait(uint32_t until) { if ((int32_t)(until - now) > 0) now = until; }
void radio_tune(uint32_t c, uint32_t access, uint32_t crc) { channel = c, (void)access, (void)crc; }
void radio_fresh(void) {}
void radio_slot(uint32_t slot, uint32_t header, const uint8_t *data) {
    static uint8_t copy[255];
    if (slot > 1 || header >> 16)
        abort();
    memcpy(copy, data, header >> 8);  // so that the sanitizer sees a length beyond the data
}
void radio_send(bool answers) { (void)answers; }
void radio_listen(bool answers) { (void)answers; }
void radio_stop(void) {}
bool radio_sent(uint32_t until) { radio_wait(until - roll(300)); return roll(20); }
uint32_t radio_random(void) { return roll(1u << 31) << 1 | roll(2); }
void radio_aes(const uint8_t key[16], const uint8_t from[16], uint8_t to[16]) {  // not AES: the dice cannot forge anyway
    for (uint32_t i = 0; i < 16; i++)
        to[i] = from[i] ^ key[15 - i] ^ (uint8_t)(i * 29);
}

static void request(radio_heard_t *h) {  // to connect; now and then with a field that is wrong
    uint8_t *d = h->data;
    h->header = LL_CONNECT_IND | (roll(2) ? 0x20 : 0), h->bytes = roll(30) ? 34 : roll(40);
    for (uint32_t i = 0; i < 34; i++)
        d[i] = roll(256);
    if (roll(20))
        memcpy(d + 6, ll.address, 6);  // the host may have changed it
    if (roll(10)) {
        d[19] = 1 + roll(2), d[20] = roll(4), d[21] = 0;                    // window, offset
        d[22] = 6 + roll(20), d[23] = 0, d[24] = roll(3), d[25] = 0;        // interval, latency
        d[26] = 50 + roll(200), d[27] = 0;                                  // time limit
        d[28] = d[29] = d[30] = d[31] = 0xff, d[32] = 0x1f, d[33] = 5 + roll(12) + (roll(8) << 5);
    }
}

static void spoken(radio_heard_t *h) {  // in a connection
    static const uint8_t after[] = {11, 7, 1, 22, 12, 0, 0, 1, 8, 8, 0, 0, 5, 1, 8, 23, 23, 2, 0, 0, 8, 8, 2, 2, 4, 2};
    static uint8_t number;
    uint32_t kind = roll(8) ? roll(4) : 3;
    number ^= roll(4) != 0;  // a repetition now and then
    h->header = kind | number << 3 | roll(2) << 2 | (roll(4) ? 0 : 0x10);
    h->bytes = roll(3) ? 0 : roll(6) ? roll(40) : roll(256);
    for (uint32_t i = 0; i < h->bytes; i++)
        h->data[i] = roll(256);
    if (kind == 3 && roll(8)) {  // a control packet, mostly of the right length
        static const uint8_t calm[] = {0, 1, 7, 8, 9, 12, 14, 18, 19, 20, 21, 22};  // these alone do not end it
        h->data[0] = roll(3) ? calm[roll(sizeof calm)] : roll(20) ? roll(sizeof after) : roll(256);
        h->bytes = roll(10) && h->data[0] < sizeof after ? 1 + after[h->data[0]] : 1 + roll(30);
        if (h->data[0] < 2 && roll(4))  // an update or a map for soon
            h->data[h->bytes - 2] = roll(64), h->data[h->bytes - 1] = 0;
    }
}

bool radio_hear(uint32_t until, radio_heard_t *h) {
    if ((int32_t)(until - now) <= 0 || !roll(channel < 37 ? 8 : 3)) {
        radio_wait(until);
        return false;
    }
    now += roll(until - now);
    h->start = now, h->dbm = -roll(100);
    packets++;
    if (channel < 37)
        spoken(h), spoken_to++;
    else if (roll(3))
        request(h);
    else {
        h->header = roll(256), h->bytes = roll(4) ? 6 + roll(32) : roll(256);
        for (uint32_t i = 0; i < h->bytes; i++)
            h->data[i] = roll(256);
        if (ll.start.on && roll(2)) {  // the advertiser that the host wants a connection with
            h->header = LL_ADV_IND | (roll(2) ? 0x20 : 0) | (ll.start.peer.random ? 0x40 : 0);
            memcpy(h->data, ll.start.peer.address, 6);
        }
    }
    now += radio_air_us(h->bytes);
    return true;
}

static void command(uint16_t code, const uint8_t *data, uint32_t bytes) {
    uint8_t packet[4 + 3 + 64 + 3] = {0};
    uint32_t whole = 4 + ((3 + bytes + 3) & ~3u), head = (3 + bytes) | 1u << 24;
    if ((rings.down_out - rings.down_in - 4) % RING < whole)
        return;
    memcpy(packet, &head, 4);
    packet[4] = code, packet[5] = code >> 8, packet[6] = bytes;
    memcpy(packet + 7, data, bytes);
    for (uint32_t i = 0; i < whole; i++)
        rings.down[(rings.down_in + i) % RING] = packet[i];
    rings.down_in = (rings.down_in + whole) % RING;
}

static void host(void) {
    static const uint16_t codes[] = {0x0406, 0x041d, 0x0c01, 0x0c03, 0x0c31, 0x0c33, 0x0c35, 0x0c63, 0x0c7b, 0x0c7c, 0x1001, 0x1002, 0x1003,
                                     0x1005, 0x1009, 0x1405, 0x2001, 0x2002, 0x2003, 0x2005, 0x2006, 0x2008, 0x2009, 0x200a, 0x200b, 0x200c,
                                     0x200d, 0x200e, 0x200f, 0x2010, 0x2011, 0x2012, 0x2013, 0x2014, 0x2015, 0x2016, 0x2017, 0x2018, 0x2019,
                                     0x201a, 0x201b, 0x201c, 0x2022, 0x2023, 0x2024, 0x202f, 0xfc01};
    uint8_t d[64];
    uint32_t bytes = roll(8) ? 32 : roll(65);
    for (uint32_t i = 0; i < sizeof d; i++)
        d[i] = roll(4) ? roll(3) : roll(256);
    uint16_t code = roll(50) ? codes[roll(sizeof codes / sizeof *codes)] : roll(65536);
    if (code == 0x0c03 && roll(20))
        return;  // a reset only now and then
    if (roll(4))
        d[0] = LL_HANDLE, d[1] = 0;
    if (code == 0x200d && roll(4)) {  // mostly: a connection with good timing
        memset(d, 0, 25);
        d[13] = d[15] = 6 + roll(20), d[19] = 100;
        bytes = 25;
    }
    if (code == 0x200a && roll(4)) {  // mostly: advertise for connections, with all events on
        memset(d, 0xff, 8);
        command(0x0c01, d, 8), command(0x2001, d, 8);
        memset(d, 0, 15);
        d[0] = d[2] = 0x20, d[13] = 7;
        command(0x2006, d, 15);
        d[0] = 1;
        bytes = 1;
    }
    command(code, d, bytes);
    if (!roll(3)) {  // data for the connection
        uint32_t n = roll(8) ? roll(60) : roll(252), whole = 4 + ((4 + n + 3) & ~3u), head = (4 + n) | 2u << 24;
        uint8_t packet[4 + 4 + 252 + 3] = {0};
        if ((rings.down_out - rings.down_in - 4) % RING < whole)
            return;
        memcpy(packet, &head, 4);
        packet[4] = LL_HANDLE, packet[5] = roll(2) ? 0x20 : 0x10, packet[6] = roll(30) ? n : roll(256);
        for (uint32_t i = 0; i < whole; i++)
            rings.down[(rings.down_in + i) % RING] = packet[i];
        rings.down_in = (rings.down_in + whole) % RING;
    }
}

static void read_up(void) {  // the host takes its packets
    while (rings.up_out != rings.up_in) {
        uint32_t head = 0;
        for (uint32_t i = 0; i < 4; i++)
            head |= (uint32_t)rings.up[(rings.up_out + i) % RING] << 8 * i;
        uint32_t bytes = head & 0xffffff;
        if (bytes > 4 + 255 || (head >> 24 != 2 && head >> 24 != 4))
            abort();
        rings.up_out = (rings.up_out + 4 + ((bytes + 3) & ~3u)) % RING;
    }
}

int main(int argc, char **argv) {
    uint32_t rounds = argc > 1 ? atoi(argv[1]) : 200000;
    dice = argc > 2 ? atoi(argv[2]) : 1;
    hci_start(&rings, address);
    for (uint32_t i = 0; i < rounds; i++) {
        if (!roll(6))
            host();
        hci_step();
        bool was = ll_connected();
        ll_step();
        connections += ll_connected() && !was;
        if (roll(3))
            read_up();
        radio_wait(roll(4) ? ll_next() : now + roll(roll(8) ? 3000 : 3000000));
    }
    printf("%u packets heard, %u of them in %u connections, %u packets of the host without sense\n", packets, spoken_to, connections, hci_faults);
    return 0;
}
