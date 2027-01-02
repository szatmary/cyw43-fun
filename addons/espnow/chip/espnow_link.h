// SPDX-License-Identifier: MIT
// Between espnow.c in the chip and firmware/wifi/link.c, with our own firmware
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "../../../firmware/radio/frame.h"

// link.c has these. From now on the action frames of all stations come to espnow_frame(), and a station does not sleep between
// the beacons any more. channel: where to listen while the board is in no network and is no access point, CYW_CHANNEL_FIRST to
// CYW_CHANNEL_LAST: there every country lets us send without having heard a network. 0 = as before, and the first one at first.
// Again with another channel: it goes there. False = not this channel
bool link_direct(uint32_t channel);
uint32_t link_channel(void);  // where the radio is: that of the network or of our access point, else the one above. 0 = it searches
// A frame from the frame control on, which gets its number and our address here. One at a time. False = not now
bool link_direct_send(uint8_t *frame, uint32_t bytes);
typedef enum { LINK_ON_ITS_WAY, LINK_ARRIVED, LINK_LOST } link_sent_t;
link_sent_t link_direct_sent(void);  // what became of it. LINK_ARRIVED: acknowledged, or sent if it was for everybody

// espnow.c has this one. True = it was a message of ESP-NOW
bool espnow_frame(const wmac_frame_t *m);
