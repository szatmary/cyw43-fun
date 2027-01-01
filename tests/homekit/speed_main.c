// SPDX-License-Identifier: MIT
// Prints what speed.c finds, again and again. The time of the Pico next to the chip's checks its clock.
#include <stdio.h>
#include "hardware/watchdog.h"
#include "pico/cyw43_arch.h"
#include "pico/stdlib.h"
#include "cyw/program.h"
#include "speed.h"
#include "homekit_speed.h"

// The driver wants these, but this program has no network
int cyw43_tcpip_link_status(cyw43_t *self, int itf) {
    return 0;
}

void cyw43_cb_tcpip_set_link_up(cyw43_t *self, int itf) {}

void cyw43_cb_tcpip_set_link_down(cyw43_t *self, int itf) {}

void cyw43_cb_process_ethernet(void *self, int itf, size_t bytes, const uint8_t *frame) {}

static const char *const names[SPEED_COUNT] = {
    "X25519",           "Ed25519 key pair",  "Ed25519 sign",       "Ed25519 check",
    "SHA-512 1 KB",     "ChaCha20-Poly1305 1 KB", "HKDF",          "SRP prepare",
    "SRP prepare again", "SRP secret",       "SRP check"};

int main(void) {
    stdio_init_all();
    watchdog_enable(8300, true);
    cyw43_arch_init();
    cyw43_arch_enable_sta_mode();
    cyw_set_timeout(&homekit_speed, 8000);
    cyw_check(cyw_run(&homekit_speed));
    for (;;) {
        int result = 0;
        for (uint32_t i = 0; result >= 0; i++) {
            watchdog_update();
            cyw_check(homekit_speed_vector(i, &result));
            cyw_print_log();
        }
        for (uint32_t i = 0; i < SPEED_COUNT; i++) {
            uint32_t us, longest = 0, slices = 0, start = time_us_32();
            watchdog_update();
            cyw_check(homekit_speed_speed(i, &us));
            uint32_t pico_us = time_us_32() - start;
            homekit_speed_read_longest(&longest);
            homekit_speed_read_slices(&slices);
            printf("%-24s %8lu us (Pico %lu)", names[i], us, pico_us);
            if (i >= SPEED_SRP_PREPARE && i <= SPEED_SRP_SECRET)
                printf(" %lu slices, longest %lu cycles", slices, longest);
            printf("\n");
        }
        uint32_t left = 0;
        cyw_check(homekit_speed_stack_left(&left));
        printf("stack left %lu\nEND\n", left);
        watchdog_update();
        sleep_ms(2000);
    }
}
