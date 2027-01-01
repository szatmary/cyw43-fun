// Test program for modules/net, driven by tests/net.py over USB. The commands are in ops.h; here are those that only the
// board has. A command over its time limit, a crash and a stopped timer interrupt end in a restart by the watchdog.
#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include "pico/bootrom.h"
#include "pico/stdlib.h"
#include "hardware/watchdog.h"
#include "cyw/program.h"
#include "cyw_net.h"
#include "cyw_net_chip.h"
#include "ops.h"

enum { WATCHDOG_MS = 3000, FEED_MS = 250, IDLE_LIMIT = 10 };

static bool restarted, started;
static volatile uint32_t limit_ms;  // the watchdog is fed until this time

static bool feed(repeating_timer_t *timer) {
    if ((int32_t)(limit_ms - to_ms_since_boot(get_absolute_time())) > 0)
        watchdog_update();
    return true;
}

// ---- Platform -----------------------------------------------------------------------------------

uint64_t platform_us(void) {
    return time_us_64();
}

void platform_wait_ms(uint32_t ms) {
    sleep_ms(ms);
}

void platform_limit(uint32_t seconds) {
    limit_ms = to_ms_since_boot(get_absolute_time()) + seconds * 1000;
}

bool platform_read_line(char *line, size_t size) {
    size_t n = 0;
    bool whole = true;
    for (;;) {
        platform_limit(IDLE_LIMIT);
        int c = getchar_timeout_us(10000);
        if (c == PICO_ERROR_TIMEOUT) {
            cyw_print_log();
        } else if (c == '\n') {
            line[n] = 0;
            return whole;
        } else if (n < size - 1) {
            line[n++] = c;
        } else {
            whole = false;
        }
    }
}

// ---- Commands -----------------------------------------------------------------------------------

static void chip_result(int e) {
    if (e)
        ops_fail("CHIP", " %d %s", e, cyw_strerror(e));
    else
        ops_ok("");
}

static void do_hello(char **a, int n) {
    ops_ok("board=%s reset=%s started=%d", PICO_BOARD, restarted ? "watchdog" : "power", started);
}

static void do_start(char **a, int n) {
    int e = cyw_net_start();
    started = !e;
    chip_result(e);
}

static void wipe(void *data, size_t bytes) {
    for (volatile uint8_t *p = data; bytes--;)
        *p++ = 0;
}

// Name and password are the next two lines. They are never printed
static void do_join(char **a, int n) {  // [timeout in ms]
    char name[34], password[65];
    uint32_t ms = n ? strtoul(a[0], NULL, 0) : 30000;
    bool whole = platform_read_line(name, sizeof name);
    whole &= platform_read_line(password, sizeof password);
    platform_limit(ms / 1000 + 30);
    int r = whole ? cyw_net_join(name, password, ms) : 0;
    wipe(name, sizeof name);
    wipe(password, sizeof password);
    if (!whole)
        ops_fail("USAGE", " name or password too long");
    else if (r < 0)
        ops_errno("");
    else
        ops_ok("");
}

static void do_leave(char **a, int n) {
    cyw_net_leave();
    ops_ok("");
}

static void do_static(char **a, int n) {  // ip mask gateway dns
    uint32_t v[4];
    for (int i = 0; i < 4; i++) {
        if (inet_pton(AF_INET, a[i], &v[i]) != 1) {
            ops_fail("USAGE", " address");
            return;
        }
    }
    if (cyw_net_static(v[0], v[1], v[2], v[3]) < 0)
        ops_errno("");
    else
        ops_ok("");
}

static void do_memory(char **a, int n) {
    net_health_t h;
    int e = cyw_net_chip_read_health(&h);
    if (e)
        chip_result(e);
    else
        ops_ok("chip=%lu chip_program=%lu chip_stack=%lu pico_heap_used=%u no_room=%lu no_send=%lu lwip_assert=%lu",
               cyw_wifi_free(), cyw_net_chip.total, h.stack_left, (unsigned)mallinfo().uordblks, h.no_room, h.no_send,
               h.lwip_assert);
}

static void do_loss(char **a, int n) {  // of 256 frames
    chip_result(cyw_net_chip_write_loss(strtoul(a[0], NULL, 0)));
}

static void do_restart(char **a, int n) {
    platform_limit(0);
    for (;;) {
    }
}

static void do_boot(char **a, int n) {
    ops_ok("");
    stdio_flush();
    sleep_ms(50);
    reset_usb_boot(0, 0);
}

const command_t platform_commands[] = {
    {"hello", 0, do_hello},
    {"start", 0, do_start},
    {"join", 0, do_join},
    {"leave", 0, do_leave},
    {"static", 4, do_static},
    {"memory", 0, do_memory},
    {"loss", 1, do_loss},
    {"restart", 0, do_restart},
    {"boot", 0, do_boot},
    {NULL, 0, NULL},
};

int main(void) {
    static repeating_timer_t timer;
    restarted = watchdog_enable_caused_reboot();
    platform_limit(IDLE_LIMIT);
    hard_assert(add_repeating_timer_ms(FEED_MS, feed, NULL, &timer));
    watchdog_enable(WATCHDOG_MS, true);
    stdio_init_all();
    ops_run();
}
