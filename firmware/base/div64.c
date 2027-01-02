// SPDX-License-Identifier: MIT
#include "div64.h"

uint64_t cyw_div64(uint64_t n, uint32_t by, uint32_t *rest) {
    uint32_t high = n >> 32, low = n, left = high % by, q = 0;
    if (!left) {  // also every number of 32 bits
        q = low / by;
        left = low % by;
    } else
        for (uint32_t bit = 1u << 31; bit; bit >>= 1) {  // left < by: one bit of the result at a time
            uint32_t over = left >> 31;
            left = left << 1 | !!(low & bit);
            if (over || left >= by) {
                left -= by;
                q |= bit;
            }
        }
    if (rest)
        *rest = left;
    return (uint64_t)(high / by) << 32 | q;
}
