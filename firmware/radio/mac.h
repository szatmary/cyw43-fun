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
void key(const uint8_t k[16], uint32_t number);
bool mac_full(void);                     // no place for one more frame to send
uint32_t mac_waiting(void);              // frames that are not sent yet
bool mac_send(const uint8_t *f, uint32_t bytes, bool fast);  // puts it into the queue, see wmac.c
void mac_poll(void);

// The program has these two. They run where mac_poll() does
wmac_frame_t *mac_place(void);    // for a frame, NULL = no room. wmac.c has one of them at most
void mac_take(wmac_frame_t *m);   // it is complete
