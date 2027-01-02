// What the chip and the Pico tell each other about the radio, with CYW_NET_BARE
#pragma once
#include <stdbool.h>
#include "../radio/frame.h"

typedef struct {
    uint8_t address[6];  // ours
    uint8_t seed[32] __attribute__((aligned(8)));  // random
} link_start_t;

typedef struct {
    char name[33];
    char password[65];  // or the key of WPA2 as 64 digits, see join_network()
} link_network_t;

typedef enum { AP_OPEN, AP_WPA2, AP_WPA2_WPA3, AP_WPA3 } ap_security_t;  // the third: each station takes the better one that it knows
typedef struct {
    char name[33], password[64];  // the second for WPA3
    uint8_t key[32];              // for WPA2, made of the two by wpa_key.c
    uint8_t security;             // ap_security_t
} link_open_t;  // our own network

typedef struct {
    uint8_t address[4][6];  // STATIONS of mac.h
} link_stations_t;

typedef struct {
    bool up;          // in the network, with or without an IP address
    int8_t channel;   // of the access point, 0 = not found since radio_enter()
    int8_t dbm;
    int8_t error;     // the radio could not be tuned, CYW_E_...
    bool unfit;       // the network is there, but only in ways that we do not take
} link_joined_t;

typedef struct {        // for measurements. The Pico may set all of it to 0
    uint32_t cycles;    // the interrupt took so many, of 96 in a us
    uint32_t deaf;      // longest time between two looks at the radio, cycles
    uint32_t full;      // frames that were not acknowledged because there was no room for them
} link_count_t;

typedef struct {
    wmac_count_t mac;
    uint32_t old, wrong;  // answered, but thrown away: its number was there already, or its proof is wrong
    uint32_t waiting;     // not sent yet
    uint32_t joins, keys;  // how often it joined, and how many new keys came, for us and for everybody
    uint32_t beacon_ms, ours_ms;  // since the last beacon of our access point, and the last good frame for us
} link_frames_t;
