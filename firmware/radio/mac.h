// wmac.c inside of a chip program that has the rest of the work too, see firmware/wifi. Its CYW_CALL()s are plain
// functions then, and only mac_poll() may run in an interrupt, and of the others only during mac_send()
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "frame.h"

extern wmac_count_t count;
int start(const uint8_t address[6], int dbm);
int tune(uint32_t channel);
void slot(bool is_short);
void join(const uint8_t address[6], uint32_t rates);
// For the frames between the access point and us. number: 1 to 255, another one for every key; 0 = no key. While there is
// one from before, too, the MAC tries both in turns to open frames, until one is good
enum { KEY, KEY_BEFORE, MAC_KEYS };
void key(uint32_t which, const uint8_t k[16], uint32_t number);
void key_to_send(uint32_t which);        // for the next frames of mac_send()
bool mac_full(void);                     // no place for one more frame to send
uint32_t mac_waiting(void);              // frames that are not sent yet
bool mac_send(const uint8_t *f, uint32_t bytes, bool fast);  // puts it into the queue, see wmac.c
void mac_poll(void);
// No network is wanted: the receiver is off and Bluetooth has the antenna, but for the frames that still wait to be sent
void mac_rest(bool on);
// Sleep between beacons, doze.h. It begins when a frame with SLEEPS was acknowledged, and ends with one without
void mac_doze(uint32_t number, uint32_t interval);  // see doze_begin(); join() and tune() end it
void mac_doze_group(bool more);  // see doze_group()
doze_wish_t mac_doze_wish(void);

// The program has these two. They run where mac_poll() does
wmac_frame_t *mac_place(void);    // for a frame, NULL = no room. wmac.c has one of them at most
void mac_take(wmac_frame_t *m);   // it is complete
