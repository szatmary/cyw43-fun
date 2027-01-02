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
#include "hardware/sync.h"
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
#if CYW_NET_BLUETOOTH
#include "bt_ops.h"
#endif
#include "ops.h"
#include "../limit.h"
#if CYW_NET_BARE
#include "../radio_line.h"
#endif

enum { IDLE_LIMIT = 10, LOG_US = 1000000 };

static bool restarted, started;

// ---- Platform -----------------------------------------------------------------------------------

uint64_t platform_us(void) {
    return time_us_64();
}

void platform_wait_ms(uint32_t ms) {
    sleep_ms(ms);
}

void platform_limit(uint32_t seconds) {
    limit_set(seconds);
}

static volatile bool typed;

static void on_typed(void *unused) {  // in an interrupt
    typed = true;
    __sev();
}

// Sleeps while nothing comes: getchar_timeout_us() of pico-sdk would not
bool platform_read_line(char *line, size_t size) {
    size_t n = 0;
    bool whole = true;
    for (;;) {
        platform_limit(IDLE_LIMIT);
        typed = false;  // before the look: what comes after it sets it again
        int c = getchar_timeout_us(0);
        if (c == PICO_ERROR_TIMEOUT) {
            cyw_print_log();
            uint64_t end = time_us_64() + LOG_US;
            while (!typed && !cyw_idle_until(end)) {
            }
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

static void do_tell(char **a, int n) {
    limit_tell();
    ops_ok("");
}

#if CYW_NET_BARE
static void do_radio(char **a, int n) {
    char text[700];
    if (radio_line(text, sizeof text))
        ops_ok("%s", text);
    else
        ops_fail("CHIP", "");
}
#endif

// The Pico does nothing for the chip meanwhile, as if it were asleep
static void do_hold(char **a, int n) {  // ms
    uint32_t ms = strtoul(a[0], NULL, 0);
    platform_limit(ms / 1000 + IDLE_LIMIT);
#if CYW_NET_BARE
    sleep_ms(ms);
#else
    cyw43_arch_lwip_begin();  // the driver works in the background otherwise
    sleep_ms(ms);
    cyw43_arch_lwip_end();
#endif
    ops_ok("");
}

#if CYW_NET_HTTP
static void do_http_listen(char **a, int n) {  // port
    int server = http_listen(atoi(a[0]));
    if (server < 0)
        ops_errno("");
    else
        ops_ok("%d", server);
}

static void do_http_serve(char **a, int n) {  // server requests: answers each with its path, then closes the server
    static http_head_t head;
    int server = atoi(a[0]), fd;
    bool good = true;
    for (int i = 0; good && i < atoi(a[1]); i++) {
        fd = http_accept(server, &head);
        good = fd >= 0 && !http_reply_text(fd, 200, "text/plain", head.path);
        if (fd >= 0)
            good &= !cyw_closesocket(fd);
    }
    int e = errno;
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

static void do_pool(char **a, int n) {  // its blocks, and how many were free when there were the fewest
#ifdef CYW_NET_TIGHT
    net_health_t h;
    int e = cyw_net_chip_read_health(&h);
    if (e)
        chip_result(e);
    else
        ops_ok("blocks=%lu free=%lu least=%lu", h.blocks, h.blocks_free, h.blocks_least);
#else
    errno = EOPNOTSUPP;
    ops_errno("");
#endif
}

#ifdef CYW_NET_TIGHT
// The time as the program gets it, and how many answers of servers the chip has had
static void do_clock(char **a, int n) {
    struct timespec now = {0};
    uint32_t wrong = 0;
    net_clock_t c = {0};
    int r, e = cyw_net_time(&now, &wrong) ? errno : 0;
    if (cyw_net_chip_time_read(&c, &r) || (e && e != ETIME))
        ops_errno("");
    else
        ops_ok("known=%d seconds=%lu ns=%lu wrong_ms=%lu answers=%lu", !e, (unsigned long)now.tv_sec, (unsigned long)now.tv_nsec,
               (unsigned long)wrong, (unsigned long)c.answers);
}

static void do_time_server(char **a, int n) {  // name or address, "-" = the one of the build; 1 = first the one of the network
    if (cyw_net_time_server(strcmp(a[0], "-") ? a[0] : NULL, atoi(a[1])))
        ops_errno("");
    else
        ops_ok("");
}

static void do_icmp(char **a, int n) {  // address, limit in ms: a ping of our own, and the time that the chip measured
    uint32_t ip, us;
    if (inet_pton(AF_INET, a[0], &ip) != 1)
        ops_fail("USAGE", " address");
    else if (cyw_ping(ip, ops_number(a[1]), &us))
        ops_errno("");
    else
        ops_ok("us=%lu", (unsigned long)us);
}
#endif

static void do_frames(char **a, int n) {  // since the start
    net_health_t h;
    int e = cyw_net_chip_read_health(&h);
    if (e)
        chip_result(e);
    else
        ops_ok("in=%lu out=%lu no_send=%lu timeouts=%lu fast=%lu", h.frames_in, h.frames_out, h.no_send, h.tcp_timeouts,
               h.tcp_fast);
}

static void do_refused(char **a, int n) {  // clients that got a reset because too many waited
#ifdef CYW_NET_TIGHT
    net_health_t h;
    int e = cyw_net_chip_read_health(&h);
    if (e)
        chip_result(e);
    else
        ops_ok("%lu", h.refused);
#else
    errno = EOPNOTSUPP;
    ops_errno("");
#endif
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

// How much the Pico slept. The numbers wrap, net.py takes differences
static void do_activity(char **a, int n) {
    cyw_activity_t v = cyw_activity();
    ops_ok("us=%lu asleep=%lu wakes=%lu transfers=%lu", (unsigned long)time_us_32(), (unsigned long)(uint32_t)v.asleep_us,
           (unsigned long)v.wakes, (unsigned long)v.transfers);
}

#if PICO_RP2040
// Which clocks go on while the Pico sleeps. keep0 keep1
static void do_idle_clocks(char **a, int n) {
    cyw_idle_clocks(strtoul(a[0], NULL, 0), strtoul(a[1], NULL, 0));
    ops_ok("");
}
#endif

static volatile bool is_ready;

static void ready(void *context) {
    is_ready = true;
}

// Sleeps until a call of cyw_net_on_ready(), with nothing else. fd events ms
static void do_on_ready(char **a, int n) {
    struct pollfd p = {.fd = atoi(a[0]), .events = atoi(a[1])};
    uint64_t end = time_us_64() + atoi(a[2]) * 1000ull;
    is_ready = false;
    int r = cyw_net_on_ready(ready, NULL);
    while (!r && !(r = cyw_poll(&p, 1, 0))) {
        while (!is_ready && !cyw_idle_until(end)) {
        }
        if (!is_ready)
            break;
        is_ready = false;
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
    {"stations", 0, do_stations},
#endif
#if CYW_NET_REKEY
    {"rekey", 1, do_rekey},
    {"events", 0, do_events},
#endif
#if CYW_NET_HTTP
    {"http_listen", 1, do_http_listen},
    {"http_serve", 2, do_http_serve},
    {"http_get", 1, do_http_get},
    {"http_form", 2, do_http_form},
#endif
#if CYW_NET_MQTT
    {"mqtt", 1, mqtt_command},
#endif
#if CYW_NET_BLUETOOTH
    {"bt", 1, bt_command},
#endif
#if CYW_NET_BARE
    {"radio", 0, do_radio},
#endif
    {"hold", 1, do_hold},
    {"memory", 0, do_memory},
    {"activity", 0, do_activity},
#if PICO_RP2040
    {"idle_clocks", 2, do_idle_clocks},
#endif
    {"on_ready", 3, do_on_ready},
#ifdef CYW_NET_TIGHT
    {"clock", 0, do_clock},
    {"time_server", 2, do_time_server},
    {"icmp", 2, do_icmp},
#endif
    {"frames", 0, do_frames},
    {"refused", 0, do_refused},
    {"pool", 0, do_pool},
    {"loss", 1, do_loss},
    {"tell", 0, do_tell},
    {"restart", 0, do_restart},
    {"boot", 0, do_boot},
    {NULL, 0, NULL},
};

int main(void) {
    restarted = watchdog_enable_caused_reboot();
    platform_limit(IDLE_LIMIT);
    limit_begin();
    stdio_init_all();
    stdio_set_chars_available_callback(on_typed, NULL);
    ops_run();
}
