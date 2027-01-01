// Joins a WPA2 network and stays in it: search, the requests, the keys with wpa.h, and another search when
// it was lost. It knows no IP
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "wmac.h"  // made from wmac.c

extern int join_channel, join_dbm;  // of the access point; 0 = not found yet
extern bool join_unfit;             // it is there, but not with WPA2 and AES, for example only with WPA3

void join_begin(uint8_t address[6]);   // after cyw_run(). Gives our address
void join_network(const char *name);   // after wpa_password() or wpa_pmk()
void join_leave(void);
void join_poll(void);  // call it all the time
bool join_up(void);    // the keys are there
// content: from the LLC header on. False = nobody acknowledged it
bool join_send(const uint8_t to[6], const uint8_t *content, uint32_t bytes);

// The user of it has these two
void join_link(bool up);  // the network is there, or lost
void join_packet(const uint8_t *frame, const uint8_t *content, uint32_t bytes);  // received and decrypted
