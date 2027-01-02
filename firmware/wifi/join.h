// Joins a network with WPA3 or WPA2 and stays in it: search, the requests, the keys with sae_join.h and wpa.h, and another
// search when it was lost. It knows no IP
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "../radio/frame.h"

extern int join_channel, join_dbm;  // of the access point; 0 = not found yet
extern uint32_t join_times;         // how often it was there
extern bool join_unfit;             // the search found the network, but only in ways that we do not take

void join_begin(const uint8_t address[6]);  // ours. Once, when the radio runs, with wpa_seed()
// password: 8 to 63 characters. Or 64 hexadecimal digits, the finished key of WPA2, and then WPA3 is not used. Both are copied
void join_network(const char *name, const char *password);
void join_leave(void);
bool join_frame(wmac_frame_t *m);  // with each that comes. The result of join_packet(), or false
void join_step(void);              // call it all the time
bool join_busy(void);  // it calculates and needs the next join_step() soon
void join_awake(bool on);  // no sleep between the beacons meanwhile
bool join_wanted(void);  // join_network() was called, and join_leave() not since then
bool join_up(void);    // the keys are there
bool join_ready(void);  // and no answer about new ones waits, which has to go first
// content: from the LLC header on. False = nobody acknowledged it
bool join_send(const uint8_t to[6], const uint8_t *content, uint32_t bytes);
// Only the 24 bytes before it, for who has the content in place. calm: nobody answers this packet. While we sleep between the
// beacons it then says that we go on sleeping, and the access point goes on keeping what comes for us
void join_head(uint8_t *f, const uint8_t to[6], bool calm);

// The user of it has these two
void join_link(bool up);  // the network is there, or lost
// Received and decrypted, the content is inside of m. True = it keeps m
bool join_packet(wmac_frame_t *m, uint8_t *content, uint32_t bytes);
