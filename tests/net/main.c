// Test program for the sockets, driven by tests/net.py over USB. The commands are in ops.h; here are those that only the
// board has. A command over its time limit, a crash and a stopped timer interrupt end in a restart by the watchdog.
#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "pico/bootrom.h"
#if !CYW_NET_BARE
#include "pico/cyw43_arch.h"
#endif
#include "pico/stdlib.h"
#include "hardware/watchdog.h"
#include "cyw/program.h"
#include "cyw_net.h"
#include "cyw_net_chip.h"
#if CYW_NET_AP
#include "cyw_ap.h"
#endif
#if CYW_NET_REKEY
#include "rekey.h"
#endif
#if CYW_NET_HTTP
#include "cyw_http.h"
#endif
#if CYW_NET_MQTT
#include "mqtt_ops.h"
#endif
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

#if CYW_NET_AP
// Name and password as for join, an empty password opens the network to everybody
static void do_ap(char **a, int n) {  // channel portal
    char name[34], password[65];
    bool whole = platform_read_line(name, sizeof name);
    whole &= platform_read_line(password, sizeof password);
    cyw_net_ap_portal(atoi(a[1]));
    int r = whole ? cyw_net_ap(name, password, atoi(a[0])) : 0;
    wipe(password, sizeof password);
    if (whole)
        ops_result(r);
    else
        ops_fail("USAGE", " name or password too long");
}

static void do_ap_stop(char **a, int n) {
    ops_result(cyw_net_ap_stop());
}

static void do_ap_address(char **a, int n) {  // ip mask
    uint32_t ip, mask;
    if (inet_pton(AF_INET, a[0], &ip) != 1 || inet_pton(AF_INET, a[1], &mask) != 1) {
        ops_fail("USAGE", " address");
        return;
    }
    cyw_net_ap_address(ip, mask);
    ops_ok("");
}

// How the firmware proves the password in the network it has joined: 40000 = WPA3, 80 = WPA2
static void do_proof(char **a, int n) {
    enum { IOCTL_GET_WPA_AUTH = 164 << 1 };
    uint32_t auth = 0;
    if (cyw43_ioctl(&cyw43_state, IOCTL_GET_WPA_AUTH, sizeof auth, (uint8_t *)&auth, CYW43_ITF_STA))
        ops_fail("CHIP", "");
    else
        ops_ok("%lx", auth);
}

static void do_ap_security(char **a, int n) {  // a number of cyw_ap.h
    cyw_net_ap_security(atoi(a[0]));
    ops_ok("");
}

static void do_stations(char **a, int n) {
    cyw_net_station_t list[CYW_NET_AP_LEASES];
    char text[32 * CYW_NET_AP_LEASES] = "", ip[INET_ADDRSTRLEN];
    int count = cyw_net_ap_stations(list, CYW_NET_AP_LEASES);
    for (int i = 0; i < count; i++) {
        const uint8_t *m = list[i].mac;
        size_t at = strlen(text);
        snprintf(text + at, sizeof text - at, " %02x%02x%02x%02x%02x%02x=%s", m[0], m[1], m[2], m[3], m[4], m[5],
                 inet_ntop(AF_INET, &list[i].ip, ip, sizeof ip));
    }
    if (count < 0)
        ops_errno("");
    else
        ops_ok("count=%d%s", count, text);
}
#endif

#if CYW_NET_BARE
static void do_radio(char **a, int n) {  // since the last time
    static uint32_t before;
    static const link_count_t none;
    link_count_t c;
    wmac_count_t w;
    uint32_t now = time_us_32(), us = now - before;
    if (cyw_net_chip_read_radio(&c) || cyw_net_chip_write_radio(&none) || cyw_net_chip_radio_count(&w)) {
        ops_fail("CHIP", "");
        return;
    }
    before = now;
    ops_ok("ms=%lu irq_percent=%lu deaf_us=%lu full=%lu good=%lu bad=%lu answered=%lu "
           "again=%lu missing=%lu sent=%lu lost=%lu", us / 1000, (uint32_t)(c.cycles / 96ull * 100 / us), c.deaf / 96, c.full, w.good, w.bad, w.acknowledged, w.again, w.missing, w.sent, w.lost);
}
#else
// The Pico does nothing for the chip meanwhile, as if it were asleep
static void do_hold(char **a, int n) {  // ms
    uint32_t ms = strtoul(a[0], NULL, 0);
    platform_limit(ms / 1000 + IDLE_LIMIT);
    cyw43_arch_lwip_begin();  // the driver works in the background otherwise
    sleep_ms(ms);
    cyw43_arch_lwip_end();
    ops_ok("");
}
#endif

#if CYW_NET_HTTP
static void do_http_serve(char **a, int n) {  // port requests: answers each with its path
    static http_head_t head;
    int server = http_listen(atoi(a[0])), fd;
    bool good = server >= 0;
    for (int i = 0; good && i < atoi(a[1]); i++) {
        fd = http_accept(server, &head);
        good = fd >= 0 && !http_reply_text(fd, 200, "text/plain", head.path);
        if (fd >= 0)
            good &= !cyw_closesocket(fd);
    }
    int e = errno;
    if (server >= 0)
        cyw_closesocket(server);
    errno = e;
    if (good)
        ops_ok("");
    else
        ops_errno("");
}

static void do_http_get(char **a, int n) {  // url
    static char page[512];
    int status = http_get(a[0], page, sizeof page);
    if (status < 0)
        ops_errno("");
    else
        ops_ok("status=%d page=%s", status, page);
}

static void do_http_form(char **a, int n) {  // url body
    int fd = http_open("POST", a[0], "Content-Type: application/x-www-form-urlencoded\r\n", strlen(a[1])), status = -1;
    if (fd >= 0 && cyw_send(fd, a[1], strlen(a[1]), 0) == (ssize_t)strlen(a[1]))
        status = http_status(fd, NULL);
    int e = errno;
    if (fd >= 0)
        cyw_closesocket(fd);
    errno = e;
    if (status < 0)
        ops_errno("");
    else
        ops_ok("status=%d", status);
}
#endif

#if CYW_NET_BARE
#define cyw_wifi_free() 0ul  // there is no heap
#endif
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

static void do_frames(char **a, int n) {  // since the start
    net_health_t h;
    int e = cyw_net_chip_read_health(&h);
    if (e)
        chip_result(e);
    else
        ops_ok("in=%lu out=%lu no_send=%lu timeouts=%lu fast=%lu", h.frames_in, h.frames_out, h.no_send, h.tcp_timeouts,
               h.tcp_fast);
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

static volatile uint32_t ready_at;

static void ready(void *context) {
    ready_at = time_us_32();
}

// Waits for a call of cyw_net_on_ready(), with nothing else. fd events ms
static void do_on_ready(char **a, int n) {
    struct pollfd p = {.fd = atoi(a[0]), .events = atoi(a[1])};
    uint32_t start = time_us_32(), ms = atoi(a[2]);
    ready_at = 0;
    int r = cyw_net_on_ready(ready, NULL);
    while (!r && !(r = cyw_poll(&p, 1, 0))) {
        while (!ready_at && time_us_32() - start < ms * 1000)
            tight_loop_contents();
        if (!ready_at)
            break;
        ready_at = 0;
    }
    int e = errno;
    cyw_net_on_ready(NULL, NULL);
    errno = e;
    if (r < 0)
        ops_errno("");
    else
        ops_ok("%d %d", r, p.revents);
}

const command_t platform_commands[] = {
    {"hello", 0, do_hello},
    {"start", 0, do_start},
    {"join", 0, do_join},
    {"leave", 0, do_leave},
    {"static", 4, do_static},
#if CYW_NET_AP
    {"ap", 2, do_ap},
    {"ap_stop", 0, do_ap_stop},
    {"ap_address", 2, do_ap_address},
    {"proof", 0, do_proof},
    {"ap_security", 1, do_ap_security},
    {"stations", 0, do_stations},
#endif
#if CYW_NET_REKEY
    {"rekey", 1, do_rekey},
    {"events", 0, do_events},
#endif
#if CYW_NET_HTTP
    {"http_serve", 2, do_http_serve},
    {"http_get", 1, do_http_get},
    {"http_form", 2, do_http_form},
#endif
#if CYW_NET_MQTT
    {"mqtt", 1, mqtt_command},
#endif
#if CYW_NET_BARE
    {"radio", 0, do_radio},
#else
    {"hold", 1, do_hold},
#endif
    {"memory", 0, do_memory},
    {"on_ready", 3, do_on_ready},
    {"frames", 0, do_frames},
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
