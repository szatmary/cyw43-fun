// SPDX-License-Identifier: MIT
// Random numbers for keys and for everything else that nobody may guess. get_rand_64() of pico-sdk is not made for that: on the
// RP2040 it starts from 64 bits of an oscillator, which are not all good, and its generator can be calculated backwards
#pragma once
#include <stdbool.h>
#include <stdint.h>

enum { CYW_RANDOM_BYTES = 32 };

// Takes 15 ms on an RP2040. False = the oscillator of the Pico does not work as it should, and `to` is all zeros
bool cyw_random(uint8_t to[CYW_RANDOM_BYTES]);
