// SPDX-License-Identifier: MIT
// A second stack, for work that stops in the middle and goes on later
#pragma once
#include <stdint.h>

// Goes on with what stopped at `to`. Comes back when somebody changes to *from
__attribute__((naked, noinline)) static void change_stack(uint32_t **from, uint32_t *to) {
    __asm volatile("push {r4-r11, lr}\n str sp, [r0]\n mov sp, r1\n pop {r4-r11, pc}");
}

// For change_stack(): work() from its beginning, on the stack that ends at `top`. It never returns
static inline uint32_t *new_stack(uint32_t *top, void (*work)(void)) {
    top[-1] = (uint32_t)work | 1;
    return top - 9;  // what change_stack() takes
}
