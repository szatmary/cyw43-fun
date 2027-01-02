// SPDX-License-Identifier: MIT
// The time of day in the chip, see "The time of day" in docs/own-firmware.md.
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "../../pico/sockets/cyw_net_types.h"

#ifndef CYW_NET_TIME_SERVER
#define CYW_NET_TIME_SERVER "pool.ntp.org"
#endif

uint32_t clock_now(void);  // Unix time, 0 = not known. Call it at least once in 49 days
bool clock_set(uint32_t now);  // from somebody who only knows the second
// From a time server: it is wrong by `wrong_ms` at most. Returns the ms after which it has to be asked again
uint32_t clock_set_exact(uint32_t seconds, uint32_t ms, uint32_t wrong_ms);  // 0 = not good enough, ask again soon
bool clock_read(net_clock_t *c);  // false = not known
