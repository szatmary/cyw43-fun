// Joins a WPA2 network and stays in it: search, the requests, the keys with wpa.h, a move to a better access point
// of the network when roam.h wants one, and another search when it was lost. It knows no IP
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "../radio/frame.h"

extern int join_channel, join_dbm;  // of the access point; 0 = not found yet
extern uint32_t join_times;         // how often it was there

void join_begin(const uint8_t address[6]);  // ours. Once, when the radio runs, with wpa_seed()
void join_network(const char *name);   // after wpa_pmk()
void join_leave(void);
bool join_frame(wmac_frame_t *m);  // with each that comes. The result of join_packet(), or false
void join_step(void);              // call it all the time
bool join_up(void);    // the keys are there, or we are between two access points of the network
bool join_ready(void);  // and no answer about new ones waits, which has to go first
// content: from the LLC header on. False = nobody acknowledged it
bool join_send(const uint8_t to[6], const uint8_t *content, uint32_t bytes);
void join_head(uint8_t *f, const uint8_t to[6]);  // only the 24 bytes before it, for who has the content in place

// The user of it has these three
void join_link(bool up);  // the network is there, or lost
void join_moved(void);    // it is there through another access point now, and was never lost
// Received and decrypted, the content is inside of m. True = it keeps m
bool join_packet(wmac_frame_t *m, uint8_t *content, uint32_t bytes);
