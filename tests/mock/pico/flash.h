// SPDX-License-Identifier: MIT
#pragma once
#include <stdint.h>

enum { PICO_OK = 0, PICO_ERROR_NOT_PERMITTED = -4 };

int flash_safe_execute(void (*f)(void *), void *arg, uint32_t ms);
