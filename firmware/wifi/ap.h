// SPDX-License-Identifier: MIT
// Our own access point: who is there, and the frames of 802.11 that let them in and out. WPA2 with a password and AES, or open.
// The keys are in wpa_ap.h, the beacon and the frames of stations that sleep in ../radio. It knows no IP.
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "../radio/frame.h"

enum { AP_CHANNELS = 11 };

// key: of the network, made of its name and password. NULL = open. False = the channel or the name is not possible
bool ap_open(const uint8_t address[6], const char *name, const uint8_t *key, uint32_t channel);
void ap_close(void);               // says goodbye to everybody
bool ap_on(void);
bool ap_frame(wmac_frame_t *m);  // with each that comes. The result of ap_packet(), or false
void ap_step(void);                // call it all the time
// An Ethernet frame is sent: content is where its type is, and before it is room for AP_BEFORE bytes, after its n bytes for AP_AFTER.
// False = there is no such station, or no room
enum { AP_BEFORE = 38, AP_AFTER = 8 };
bool ap_send(const uint8_t to[6], const uint8_t from[6], uint8_t *content, uint32_t n);
uint32_t ap_stations(uint8_t (*list)[6]);  // who is there with the right password, at most STATIONS

// The user of it has this one. For us, or for everybody. content: from the type on, inside of m. True = it keeps m
bool ap_packet(wmac_frame_t *m, const uint8_t to[6], const uint8_t from[6], uint8_t *content, uint32_t n);
