// SPDX-License-Identifier: MIT
#include "side.h"
#include <cyw_chip.h>      // not "": tests/virtual has others
#include <second_stack.h>

enum { UNUSED = 0x5354414b };
static side_work_t *running;

static void erase(side_work_t *s) {
    for (uint32_t k = 0; k < s->words; k++)
        ((volatile uint32_t *)s->memory)[k] = UNUSED;
}

void side_begin(side_work_t *s, uint32_t *memory, uint32_t bytes, void (*work)(void)) {
    s->memory = memory, s->words = bytes / 4;
    erase(s);
    s->stack = new_stack(memory + s->words, work);
}

void side_go(side_work_t *s) {
    running = s;
    s->since = cyw_time_us();
    change_stack(&s->main_stack, s->stack);
    if (s->memory[0] != UNUSED)
        __builtin_trap();  // its stack is too small
}

uint32_t side_left(const side_work_t *s) {
    uint32_t k = 0;
    while (k < s->words && s->memory[k] == UNUSED)
        k++;
    return k * 4;
}

void side_end(side_work_t *s) {
    erase(s);
    s->stack = 0;
}

void side_wait(void) {
    change_stack(&running->stack, running->main_stack);
}

void side_pause(void) {
    if (cyw_time_us() - running->since > SIDE_SLICE_US)
        side_wait();
}
