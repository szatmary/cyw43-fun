// SPDX-License-Identifier: MIT
// Long calculations beside the main loop. Each has a stack of its own, and stops in the middle when its time is over, so that
// the others get a turn. At most one runs at any moment, as all of them are called by the main loop.
#pragma once
#include <stdbool.h>
#include <stdint.h>

enum { SIDE_SLICE_US = 5000 };

typedef struct {
    uint32_t *stack, *main_stack;  // where each of the two goes on
    uint32_t *memory, words;
    uint32_t since;
} side_work_t;

// work() never returns, it calls side_wait() when there is nothing to do. memory: its stack, aligned to 8
void side_begin(side_work_t *s, uint32_t *memory, uint32_t bytes, void (*work)(void));
void side_go(side_work_t *s);              // goes on with it, until it waits or its time is over
uint32_t side_left(const side_work_t *s);  // bytes of the stack that it has never used
void side_end(side_work_t *s);             // erases its stack

// For the work:
void side_wait(void);   // until the next side_go()
void side_pause(void);  // the same, but only if its time is over. Each long calculation calls it all the time
