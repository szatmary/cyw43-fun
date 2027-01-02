// SPDX-License-Identifier: MIT
// The functions of the chip that the Pico calls, in calls.c, which build.py makes from their CYW_CALL()
#pragma once
#include <stdint.h>

extern uint32_t (*const chip_calls[])(const uint32_t arg[4]);
extern const uint32_t chip_call_count;
