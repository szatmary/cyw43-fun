// The frames of 802.11 that a station and an access point both need: their types, and the parts ("elements") in them
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "../radio/frame.h"

enum { HEAD = 24, SNAP = 6, ETHERNET = 12 };  // bytes: the header of a frame, what comes before the type in it, and in Ethernet
// The first byte of a frame. Also BEACON, SEARCHES and HERE
enum { AUTH = 0xb0, ASK = 0x00, ASKED = 0x10, BYE = 0xa0, OUT = 0xc0, ACTION = 0xd0, DATA = 0x08, EMPTY = 0x48 };
enum { ASK_AGAIN = 0x20, ASKED_AGAIN = 0x30 };  // ASK and ASKED when we come from another access point of the network
enum { TO_NET = 1, FROM_NET = 2, MORE = 4, HIDDEN = 0x40 };  // the second one. Also SLEEPS and FOLLOWS
enum { NAME = 0, RATES = 1, CHANNEL = 3, RSN = 48, MORE_RATES = 50, WAIT = 56, RSNX = 244 };  // parts
enum { AES = 4, TKIP = 2, GROUP_CIPHER = 7 };  // the last: where the part RSN has the cipher of the frames to everybody

enum { RATES_FIRST = 10, RATES_BYTES = 13, RSN_BYTES = 22 };  // the first: of the part RATES
extern const uint8_t snap[SNAP];
extern const uint8_t our_rates[RATES_BYTES];  // two parts, RATES and MORE_RATES
extern const uint8_t our_rsn[RSN_BYTES];      // WPA2 with a password, AES for everything

enum { RSN_MUST_PROTECT = 0x40, RSN_CAN_PROTECT = 0x80 };  // in the two bytes behind the ways to join: management frames
enum { RSNX_BY_HASH = 0x20 };  // in the first byte of the part RSNX: knows hash-to-element

// What the part RSN of the other side says. p: without its first two bytes. 0: nothing that we could use, which is AES for the two of us, and
// AES or TKIP for everybody
enum { OFFERS_WPA2 = 1, OFFERS_WPA3 = 2, OFFERS_PROTECTION = 4 };  // the last: of management frames, with the cipher that we have
uint32_t rsn_offers(const uint8_t *p, uint32_t n);
// It names keys of an earlier SAE, and not this one (PMKID)
bool rsn_names_other(const uint8_t *p, uint32_t n, const uint8_t id[16]);
const uint8_t *find_part(const uint8_t *p, const uint8_t *end, uint8_t number);  // with its first two bytes, NULL = it is not there
