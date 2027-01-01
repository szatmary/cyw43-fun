// SPDX-License-Identifier: MIT
// Waiting for the chip without asking it again and again, see "Sleeping" in docs/tcpip.md. Only with CYW_NET_TIGHT and
// CYW_NET_BARE yet.
#include "hardware/sync.h"
#include "pico/stdlib.h"
#include "cyw/program.h"
#include "socket.h"

static volatile bool heard = true;  // no signal will come before the next number
static volatile bool call_next;
static void (*volatile on_ready)(void *);
static void *ready_context;

static void signal_in(void) {
    heard = true;
    if (call_next && on_ready) {
        call_next = false;
        on_ready(ready_context);
    }
    __sev();
}

void net_signals_begin(void) {
    cyw_signal_begin(signal_in);
}

// The chip signals each change that the next look at the status does not see
static int ask(void) {
    static uint32_t number;
    if (!heard)
        return 0;
    heard = false;
    cyw_signal_next();
    number++;
    return cyw_net_chip_write_watch(number) ? net_fail(EIO) : 0;
}

int net_pause(uint64_t until_us) {
    while (!heard && !best_effort_wfe_or_timeout(from_us_since_boot(until_us)))
        ;
    return ask();
}

int net_call_next(void) {
    if (!on_ready)
        return 0;
    call_next = true;
    return ask();
}

int cyw_net_on_ready(void (*f)(void *context), void *context) {
    on_ready = NULL;  // never the new one with the old context
    ready_context = context;
    on_ready = f;
    return 0;
}
