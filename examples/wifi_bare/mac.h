// wmac.c inside of a chip program that has the rest of the work too, see modules/net/bare. Its CYW_CALL()s are plain
// functions then, and only mac_poll() may run in an interrupt, never during another one of them
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "frame.h"

extern wmac_count_t count;
int start(const uint8_t address[6], int dbm);
int tune(uint32_t channel);
void slot(bool is_short);
void join(const uint8_t address[6]);
void key(const uint8_t k[16], uint32_t number);
int send(const uint8_t f[WMAC_MOST], uint32_t bytes, uint32_t fast);
void mac_poll(void);

// The program has these two. They run where mac_poll() and send() do
wmac_frame_t *mac_place(void);          // for the next frame, NULL = no room
void mac_take(const wmac_frame_t *m);   // it is complete
