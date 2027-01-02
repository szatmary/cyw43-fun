// SPDX-License-Identifier: MIT
// SAE, the side of our own access point: a station begins, with its commit. One handshake at a time, and one station may wait behind it. What
// comes out of it is in kept.h, under the address of the station, which then asks to join like one that has joined before
#pragma once
#include <stdbool.h>
#include <stdint.h>

void sae_ap_begin(const uint8_t address[6], const char *name, const char *password);
void sae_ap_end(void);   // forgets everything
void sae_ap_step(void);  // call it all the time
bool sae_ap_busy(void);  // it calculates
void sae_ap_frame(const uint8_t from[6], const uint8_t *in, uint32_t bytes);  // authentication with SAE, without its header
// The last handshake was with this station, and it did not use hash-to-element
bool sae_ap_hunted(const uint8_t station[6]);

// The user of it has this one: sends authentication to a station, at most 110 bytes. false = no room now
bool sae_ap_send(const uint8_t to[6], const uint8_t *content, uint32_t bytes);
