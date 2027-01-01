// SPDX-License-Identifier: MIT
// Between tight.c and the radio: link_tight.c with the vendor firmware, ../bare/link.c without. All of it is for the main
// loop.
#pragma once
#include <stdbool.h>
#include <stdint.h>

// tight.c: an Ethernet frame came. True = it is kept until link_free(packet). It is changed, and `room` bytes after it
// belong to the packet too
bool net_input(uint8_t *frame, uint32_t bytes, uint32_t room, void *packet);

// The link
void link_round(void);  // gives all that have come to net_input()
bool link_idle(void);   // none have
void link_free(void *packet);
uint8_t *link_frame(uint32_t bytes);  // place for a frame to send, one at a time. NULL = not now
bool link_send(void);   // that one. False = it got lost
enum { LINK_SPARE = 4 };  // so many packets more than TIP_PACKETS: there is always one for an ACK
