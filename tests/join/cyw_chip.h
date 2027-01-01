// What firmware/wifi/join.c needs of the chip, for a program on a PC
#pragma once
#include <stdint.h>
#include <stdio.h>

extern uint32_t now_us;
static inline uint32_t cyw_time_us(void) { return now_us; }
