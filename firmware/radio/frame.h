// What the chip and the Pico tell each other about Wi-Fi frames
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { WMAC_MOST = 1552 };  // 1500 of IP, 24 + 8 of headers, 16 of encryption
enum { WMAC_DBM = 10 };     // power for sending
#ifndef WMAC_HT
#define WMAC_HT 0           // 1 = join as a station with 802.11n (HT) where the access point has it, see ../wifi/join.c
#endif

typedef struct {     // the DMA puts a long frame here itself, see cyw_rx.h
    uint16_t bytes;  // without the checksum
    int8_t dbm;      // strength
    uint8_t opened;  // by the chip with the key of this number, and the proof was right; 0 = not
    uint8_t from;    // the frame begins so many bytes into `data`, see wmac_frame()
    uint8_t before[39];       // the DMA writes here too
    uint8_t data[WMAC_MOST];  // from the frame control on
    uint8_t checksum[4];
} __attribute__((aligned(16))) wmac_frame_t;

enum { BEACON = 0x80, SEARCHES = 0x40 };  // the first byte of a frame: of an access point, and who asks which ones there are
enum { SLEEPS = 0x10, FOLLOWS = 0x20 };  // in the second one: after it its sender sleeps, and more is kept for who gets it
enum { WMAC_QOS = 0x80 };  // in the first byte of a data frame: its header has 2 bytes more, with the traffic class

static inline bool wmac_is_qos(const uint8_t *f) {
    return (f[0] & 0x8c) == 0x88;
}

static inline uint32_t wmac_head(const uint8_t *f) {  // bytes of the header of a frame
    return wmac_is_qos(f) ? 26 : 24;
}

// Where it begins. What follows the headers of Wi-Fi is at a multiple of 4 either way: a frame with a traffic class lies 2 bytes later
static inline uint8_t *wmac_frame(wmac_frame_t *m) {
    return m->data + m->from;
}

// What an empty frame should tell the access point: nothing now, that we sleep, or that we are awake as something waits
typedef enum { DOZE_NOTHING, DOZE_SLEEP, DOZE_AWAKE } doze_wish_t;

typedef struct {
    uint32_t good, bad;     // frames of everybody by their checksum or proof
    uint32_t acknowledged;  // answered, they were for us
    uint32_t again;         // came a second time, not given to the Pico
    uint32_t broken;        // a signal without a PLCP header, or the MAC took back bytes that it had counted
    uint32_t missing;       // the DMA did not bring it, though it may be acknowledged
    uint32_t strange;       // the same, and it brought another frame
    uint32_t sent;          // times on air, without our acknowledgements
    uint32_t lost;          // not sent, or nobody acknowledged it
    uint32_t beacons;       // of our access point, good ones
    uint32_t beacon_at;     // us, the last one of them
    uint32_t ours_at;       // us, the last good frame for us, not counting acknowledgements
    // Data for us that began, good or not, at 48, 24, 12, 6, 54, 36, 18, 9, 1, 2, 5.5, 11 Mb/s, and with 802.11n at MCS 0 to 7
    uint32_t rates[20];
    uint32_t aggregates;    // answered with a Block Ack
    uint32_t parts;         // the frames in aggregates that were given on
    uint32_t off_us;        // the receiver was off, as we slept between beacons or wanted no network. Bluetooth had the antenna
    uint32_t rts, cts;      // somebody asked if it may send to us, and we answered
    uint32_t rts_bad;       // answered, as that cannot wait for the checksum, and it was wrong
    uint32_t rts_again;     // asked once more, as no data began after the last time
    uint32_t served;        // beacons of our own access point
    uint32_t late_us, latest_us;  // they were so late, all together and the worst
} wmac_count_t;
