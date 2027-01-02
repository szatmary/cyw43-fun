// WPA2 with a password, the side of the client: the four messages that make the keys, and a new key for
// the frames to everybody from time to time. The keys go to ccmp.h
#pragma once
#include <stdbool.h>
#include <stdint.h>

void wpa_seed(const uint8_t seed[32]);  // first. Random, other ones after each start
void wpa_pmk(const uint8_t key[32]);     // the key of the network, made of its name and password by wpa_key.c
// Before every try to join. rsn: what we ask for, the same as in the request to join. offer: the same element of its
// beacons. Message 3 has to repeat it: a beacon can be forged, this message not
void wpa_begin(const uint8_t ap[6], const uint8_t me[6], const uint8_t rsn[22], const uint8_t *offer);
extern bool wpa_ready;  // the keys are there

// A message about keys, from the version on. hidden: it came encrypted, and the answer has to go the same way. Puts the answer into out (room for 256 bytes) and
// returns its length, 0 = none. new_keys: call wpa_install() after the answer is sent
int wpa_message(const uint8_t *in, uint32_t bytes, bool hidden, uint8_t *out, bool *new_keys);
void wpa_install(void);
void wpa_forget(void);  // the key of the network and those of the frames
