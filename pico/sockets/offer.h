// SPDX-License-Identifier: MIT
// What a network lets devices join with, from a beacon or an answer to a search.
#pragma once
#include <stdint.h>

enum { OFFERS_WPA3 = 1, OFFERS_OTHER = 2 };  // OTHER: WPA2, and all that is older or unknown

// elements: the parts of the frame after its fixed fields, type, length and content of each. Gives one of these, or both
uint32_t offer_of(const uint8_t *elements, uint32_t bytes);
