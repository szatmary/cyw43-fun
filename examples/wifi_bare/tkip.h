// TKIP of old WPA, only to open frames. Networks for WPA and WPA2 at once use it for the frames to everybody. It is
// weak, so nothing is ever sent with it, and no frame for us alone is accepted with it
#pragma once
#include <stdint.h>

enum { TKIP_KEY = 32, TKIP_PROOF = 12 };  // bytes of the key, and of what a frame has after its content

typedef enum { TKIP_OK, TKIP_BROKEN, TKIP_FORGED } tkip_t;
// f: a frame from the access point with 24 bytes of header, 8 with its number, n of content and TKIP_PROOF.
// Opens it in its place. Forged: it had the right key, but only its first check was right
tkip_t tkip_open(const uint8_t key[TKIP_KEY], uint8_t *f, uint32_t n);
// Its parts, for tests/ccmp_native.py
void tkip_mix(const uint8_t key[16], const uint8_t from[6], uint32_t high, uint16_t low, uint8_t rc4[16]);
void tkip_michael(const uint8_t key[8], const uint8_t *head, const uint8_t *p, uint32_t n, uint8_t out[8]);
