// Large programs next to Wi-Fi, which has to be on
#pragma once
#include <stdint.h>

void start_program(const char *line);  // the command p, see programs.c

// The watchdog of main.c
void stop_feeding(uint32_t ms);  // it ends the program after this time
void feed_again(void);
