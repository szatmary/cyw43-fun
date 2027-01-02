// The TCP/IP under the responder, for main.c
#pragma once
#include <stdint.h>

void stack_begin(void);
void stack_address(const char *ip);
void stack_wait(uint32_t ms);
void stack_frame(const uint8_t *frame, uint32_t bytes);  // one that came in
void stack_resolve(const char *name);
void frame_out(const uint8_t *frame, uint32_t bytes);    // main.c: one that goes out
