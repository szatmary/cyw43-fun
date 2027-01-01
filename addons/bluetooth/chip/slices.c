// SPDX-License-Identifier: MIT
// Runs the work of BTstack on a stack of its own, so that it can stop in the middle of an elliptic curve
// multiplication and go on in the next round of the main loop. TCP/IP runs in between.
#include "parts.h"

enum { SLICE_US = 2000, WORDS = CYW_BT_STACK / 4, UNUSED = 0x5afe57ac };

static uint32_t stack[WORDS] __attribute__((aligned(8)));
static uint32_t *own, *caller;  // stack pointers of the side that waits
static void (*work)(void);
static bool inside, paused;
static uint32_t start;

// Keeps the registers on the stack in use and goes on with the other side
__attribute__((naked, noinline)) static void change(uint32_t **from, uint32_t *to) {
    __asm volatile("push {r3-r11, lr}\n str sp, [r0]\n mov sp, r1\n pop {r3-r11, pc}");
}

static void rounds(void) {
    for (;;) {
        work();
        change(&own, caller);
    }
}

void bt_slices_begin(void (*f)(void)) {
    work = f;
    for (int i = 0; i < WORDS; i++)
        stack[i] = UNUSED;
    own = stack + WORDS - 10;  // as change() leaves it
    own[9] = (uint32_t)rounds;
}

void bt_slice(void) {
    start = cyw_time_us();
    inside = true;
    paused = false;
    change(&caller, own);
    inside = false;
    btstack_assert(stack[0] == UNUSED);  // the stack was large enough
}

// From the loop of EccPoint_mult() in micro-ecc, see bluetooth.cmake
void bt_pause(void) {
    if (inside && cyw_time_us() - start >= SLICE_US) {
        paused = true;
        change(&own, caller);
    }
}

bool bt_paused(void) {
    return paused;
}

// BTstack must not be called while it is in the middle of something
void bt_finish(void) {
    while (paused)
        bt_slice();
}

uint32_t bt_stack_left(void) {
    uint32_t i = 0;
    while (i < WORDS && stack[i] == UNUSED)
        i++;
    return i * 4;
}
