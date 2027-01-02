// SPDX-License-Identifier: MIT
#pragma once
#include <stddef.h>
#include <stdint.h>

// n / by, exact, and what is left in *rest if it is not NULL. `/` and `%` of the compiler on 64 bits bring 0.9 KB of
// its library into each program; this takes 0.1 KB and uses the divider of the CPU, which has 32 bits.
// by must not be 0.
uint64_t cyw_div64(uint64_t n, uint32_t by, uint32_t *rest);
