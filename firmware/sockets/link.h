// SPDX-License-Identifier: MIT
// Between tight.c and the radio: link_tight.c with the vendor firmware, ../bare/link.c without. All of it is for the main
// loop.
#pragma once
#include <stdbool.h>
#include <stdint.h>

// tight.c: an Ethernet frame came. True = it is kept. It is changed, and `room` bytes after it
// belong to the packet too
bool net_input(uint8_t *frame, uint32_t bytes, uint32_t room, void *packet);

// The link
void link_round(void);  // gives all that have come to net_input()
bool link_idle(void);   // none have
uint32_t link_told(void);  // only with CYW_NET_BARE: another number when link_joined_t has news that the Pico waits for
void link_free(void *packet);  // only with TIP_LENT
uint8_t *link_frame(uint32_t bytes);  // place for a frame to send, one at a time. NULL = not now
bool link_send(void);   // that one. False = it got lost
bool link_back(uint8_t *frame, uint32_t bytes);  // a received frame that was changed, not longer. False = not now
// Nobody answers the frames that are sent from now on, like an announcement to a group: a station that sleeps between the beacons
// need not wake up for them. Only our own firmware uses that; the vendor's decides by itself when it sleeps
void link_calm(bool on);
void link_awake(bool on);  // no sleep between beacons meanwhile: an answer comes whose time on the way matters
