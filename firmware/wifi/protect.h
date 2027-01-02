// SPDX-License-Identifier: MIT
// Protected management frames (802.11w), which come with WPA3: nobody else can throw us out of the network. Those for us are
// encrypted like data, see ccmp.h. Those to everybody are not, but have a proof at their end (BIP with AES-CMAC), made with a
// key of its own that comes with the key for data to everybody
#pragma once
#include <stdbool.h>
#include <stdint.h>

void protect_select(uint32_t set);  // one for each access point, see ccmp_select()
void protect_forget(void);
// number: 4 or 5. last: number of the last frame that used the key. false = not such a key
bool protect_key(uint32_t number, const uint8_t key[16], uint64_t last);
// A whole frame to everybody, with its header of 24 bytes. false = not from our access point, or an old one
bool protect_proved(uint8_t *f, uint32_t bytes);
// For our own access point: puts a proof with the key 4 behind such a frame, and returns its new length, at most PROTECT_BYTES more.
// number: another one each time, always higher
enum { PROTECT_BYTES = 18 };
uint32_t protect_prove(uint8_t *f, uint32_t bytes, const uint8_t key[16], uint64_t number);
