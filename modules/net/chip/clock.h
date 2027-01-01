// SPDX-License-Identifier: MIT
#pragma once
#include <stdbool.h>
#include <stdint.h>

#ifndef CYW_NET_TIME_SERVER
#define CYW_NET_TIME_SERVER "pool.ntp.org"
#endif

uint32_t clock_now(void);  // Unix time, 0 = not known. Call it at least once in 49 days
bool clock_set(uint32_t now);
void clock_ask(void);      // there is a network: asks now, and then every hour
