// ESP-NOW: short messages between a Pico W and ESP32 boards, without a network or next to one. Not encrypted. Up to 250 bytes,
// as in version 1.
//
// With the sockets (cmake/net.cmake) only switch on CYW_NET_ESPNOW: espnow_bare.c and chip/espnow.c with our own firmware
// (CYW_NET_BARE), espnow.c with the vendor's. For the normal Wi-Fi firmware of pico-sdk without the sockets take espnow.c,
// espnow_types.h and this file, and add the line with --wrap from examples/espnow/CMakeLists.txt.
#pragma once
#include "espnow_types.h"

enum {
    ESPNOW_OK = 0,
    ESPNOW_NO_ACK = -1,   // sent several times, nobody answered
    ESPNOW_TIMEOUT = -2,  // the firmware did not say how it ended
    ESPNOW_BAD = -3,      // too long, or the firmware refused it
};

extern const uint8_t espnow_all[6];  // to everybody: nobody acknowledges that

// After cyw43_arch_enable_sta_mode() or cyw_net_start(). Without a network it listens on this channel, 1 to 13. In a
// network the channel is that of the network, whatever you say here, and the other side has to be
// there too: call it again after joining, with 0. Switches power saving off, or messages get lost.
// Returns the channel.
//
// With our own firmware: 1 to 11 without a network, the channels where every country lets a board send that has heard no network
// there; 0 = as before, 1 at first. It follows the board into its network or to its own access point by itself and back, and one
// more call with 0 tells where it is now. Returns 0 for a channel that is not allowed, and while the board searches its network.
// The board no longer sleeps between the beacons of its network, as it would not hear the others then.
uint32_t espnow_start(uint32_t channel);

// Waits until the other side has acknowledged it, about 2 to 4 ms, or up to 100 ms if nobody
// does (our own firmware: at 1 Mb/s, up to 8 times, so up to 50 ms for the longest message). ESPNOW_NO_ACK can also mean that
// it arrived and only the answer got lost. Not from an interrupt or a callback.
int espnow_send(const uint8_t to[6], const void *data, uint32_t bytes);

// The next message that has come; false = none. Up to 8 wait, more are lost and counted
bool espnow_receive(espnow_t *m);
extern volatile uint32_t espnow_lost;
