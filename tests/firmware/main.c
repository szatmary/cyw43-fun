// Starts the Wi-Fi firmware many times, driven by tests/firmware.py over USB. A packed firmware is stopped right before it
// starts, to compare the chip's RAM with the plain one. Commands: s = start and scan, d = start a damaged one, i = Wi-Fi
// on, p = start a large program (programs.c), n = scan, e = Wi-Fi off.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "hardware/watchdog.h"
#include "pico/cyw43_arch.h"
#include "pico/stdlib.h"
#include "cyw43_internal.h"
#include "cyw43_spi.h"
#include "cyw/program.h"
#include "../../firmware/base/unpack.h"
#include "firmware_echo.h"
#include "programs.h"

#if CYW_FIRMWARE_COMPRESSED
enum { MSR_MSP = 0xf380, MSR_MSP_2 = 0x8808, HERE = 0xe7fe };  // halfwords; HERE: a jump to itself
enum { CLOCK = 0x1000e, LONG_ACCESS = 0x8000 };

extern const uintptr_t plain_data;
extern const uint32_t plain_bytes;

static const uint8_t *damage;       // this byte of the firmware arrives wrong
static bool compare, held;
static uint32_t hold_at;  // offset in the unpacker
#endif
enum { WATCHDOG_MS = 3000 };

static uint32_t wrong, unpack_us, held_us, found;
static volatile uint32_t limit_ms;  // the watchdog is fed until this time
static volatile bool fed = true;

static bool feed(repeating_timer_t *timer) {
    if (fed && (int32_t)(limit_ms - to_ms_since_boot(get_absolute_time())) > 0)
        watchdog_update();
    return true;
}

static void limit(uint32_t seconds) {
    limit_ms = to_ms_since_boot(get_absolute_time()) + seconds * 1000;
}

void stop_feeding(uint32_t ms) {
    fed = false;
    watchdog_enable(ms, true);
}

void feed_again(void) {
    watchdog_enable(WATCHDOG_MS, true);
    fed = true;
}

#if CYW_FIRMWARE_COMPRESSED
// ---- Between the driver and the bus -------------------------------------------------------------

int __real_cyw43_write_bytes(cyw43_int_t *d, uint32_t fn, uint32_t a, size_t n, const uint8_t *from);
int __real_cyw43_read_reg_u8(cyw43_int_t *d, uint32_t fn, uint32_t reg);

int __wrap_cyw43_write_bytes(cyw43_int_t *d, uint32_t fn, uint32_t a, size_t n, const uint8_t *from) {
    static uint32_t part[CYW43_BUS_MAX_BLOCK_SIZE / 4];
    const uint8_t *hold = compare ? cyw_unpacker.code + hold_at : NULL;
    bool has_hold = hold >= from && hold < from + n, has_damage = damage >= from && damage < from + n;
    if (!has_hold && !has_damage)
        return __real_cyw43_write_bytes(d, fn, a, n, from);
    hard_assert(n <= sizeof part);
    memcpy(part, from, n);
    if (has_hold) {
        *(uint16_t *)((uint8_t *)part + (hold - from)) = HERE;
        held = true;
    }
    if (has_damage)
        ((uint8_t *)part)[damage - from] ^= 0x10;
    return __real_cyw43_write_bytes(d, fn, a, n, (uint8_t *)part);
}

static uint32_t window(cyw43_int_t *d, uint32_t a) {
    for (int i = 0; i < 3; i++)
        cyw43_write_reg_u8(d, BACKPLANE_FUNCTION, 0x1000a + i, (a & ~0x7fffu) >> (8 * i + 8) & 0xff);
    d->cur_backplane_window = a & ~0x7fffu;
    return (a & 0x7fff) | LONG_ACCESS;
}

static uint32_t read_word(cyw43_int_t *d, uint32_t a) {
    return cyw43_read_reg_u32(d, BACKPLANE_FUNCTION, window(d, a));
}

static void check_ram(cyw43_int_t *d) {
    uint32_t t = time_us_32(), job = cyw_unpacker.firmware_job, part[16];
    while (read_word(d, job + offsetof(unpack_job_t, result)) == UNPACK_RUNS && time_us_32() - t < 2000000)
        sleep_us(100);
    unpack_us = time_us_32() - t;
    for (uint32_t a = 0; a < plain_bytes; a += sizeof part) {
        cyw43_read_bytes(d, BACKPLANE_FUNCTION, window(d, a), sizeof part, (uint8_t *)part);
        wrong += memcmp(part, (const uint8_t *)plain_data + a, MIN(sizeof part, plain_bytes - a)) != 0;
    }
    uint32_t at = job - cyw_unpacker.bytes + hold_at, old;
    memcpy(&old, cyw_unpacker.code + (hold_at & ~3u), 4);
    cyw43_write_reg_u32(d, BACKPLANE_FUNCTION, window(d, at & ~3u), old);
    held_us = time_us_32() - t;
}

int __wrap_cyw43_read_reg_u8(cyw43_int_t *d, uint32_t fn, uint32_t reg) {
    if (held && reg == CLOCK && d->cur_backplane_window != 0xffffffff) {  // the CPU was started
        uint32_t was = d->cur_backplane_window;
        held = false;
        check_ram(d);
        window(d, was);
    }
    return __real_cyw43_read_reg_u8(d, fn, reg);
}

static void find_hold(void) {
    const uint16_t *code = (const uint16_t *)cyw_unpacker.code;
    for (uint32_t i = 0; i + 1 < cyw_unpacker.bytes / 2; i++)
        if ((code[i] & 0xfff0) == MSR_MSP && code[i + 1] == MSR_MSP_2)
            hold_at = i * 2;
    hard_assert(hold_at);
}
#endif

// ---- Commands -----------------------------------------------------------------------------------

static int on_network(void *arg, const cyw43_ev_scan_result_t *r) {
    found++;
    return 0;
}

static int scan(void) {
    cyw43_wifi_scan_options_t o = {0};
    found = 0;
    int e = cyw43_wifi_scan(&cyw43_state, &o, NULL, on_network);
    while (!e && cyw43_wifi_scan_active(&cyw43_state)) {
        cyw43_arch_poll();
        sleep_ms(1);
    }
    return e;
}

#if CYW_FIRMWARE_COMPRESSED
static int run_damaged(void) {
    cyw_program_t bad = firmware_echo;
    bad.crc ^= 1;
    return cyw_run(&bad);
}

static void start_damaged(uint32_t at) {
    compare = false;
    damage = cyw_unpacker.code + at;
    int e = cyw43_arch_init();
    cyw43_arch_enable_sta_mode();
    int on = cyw43_wifi_pm(&cyw43_state, CYW43_DEFAULT_PM);  // tries a second time
    printf("D init=%d on=%d run=%d\n", e, on, cyw_run(&firmware_echo));
    cyw43_arch_deinit();
    damage = NULL;
}
#endif

static void start_and_scan(bool with_compare) {
#if CYW_FIRMWARE_COMPRESSED
    compare = with_compare;
#endif
    wrong = unpack_us = held_us = 0;
    int e = cyw43_arch_init();
    uint32_t t = time_us_32();
    cyw43_arch_enable_sta_mode();
    uint32_t us = time_us_32() - t - held_us + unpack_us;
    int on = cyw43_wifi_pm(&cyw43_state, CYW43_DEFAULT_PM);
    uint32_t free_first = cyw_wifi_free();
    int scanned = scan(), run = CYW_E_NO_WIFI;
    t = time_us_32();
    run = cyw_run(&firmware_echo);
    uint32_t run_us = time_us_32() - t;
    int bad_run = CYW_E_DAMAGED;
#if CYW_FIRMWARE_COMPRESSED
    bad_run = run_damaged();
#endif
    int again = cyw_run(&firmware_echo);
    printf("%c init=%d on=%d start_us=%lu wrong=%lu unpack_us=%lu scan=%d found=%lu run=%d run_us=%lu bad_run=%d again=%d free_first=%lu free=%lu\n",
           with_compare ? 'C' : 'S', e, on, us, wrong, unpack_us, scanned, found, run, run_us, bad_run, again, free_first, cyw_wifi_free());
    cyw43_arch_deinit();
}

int main(void) {
    static repeating_timer_t timer;
    bool restarted = watchdog_enable_caused_reboot();
    limit(30);
    hard_assert(add_repeating_timer_ms(250, feed, NULL, &timer));
    watchdog_enable(WATCHDOG_MS, true);
    stdio_init_all();
#if CYW_FIRMWARE_COMPRESSED
    find_hold();
    const uint32_t unpacker = cyw_unpacker.bytes;
#else
    const uint32_t unpacker = 0;
#endif
    for (;;) {
        char line[40];
        uint32_t n = 0;
        int c;
        while ((c = getchar_timeout_us(10000)) != '\n') {
            limit(10);
            if (c >= 0 && n < sizeof line - 1)
                line[n++] = c;
        }
        line[n] = 0;
        limit(20);
        if (line[0] == 'h')
            printf("H packed=%d restarted=%d unpacker=%lu\n", unpacker != 0, restarted, unpacker);
        else if (line[0] == 's' || line[0] == 'c')
            start_and_scan(line[0] == 'c');
        else if (line[0] == 'i') {
            int e = cyw43_arch_init();
            cyw43_arch_enable_sta_mode();
            printf("I init=%d on=%d\n", e, cyw43_wifi_pm(&cyw43_state, CYW43_DEFAULT_PM));
        } else if (line[0] == 'p')
            start_program(line);
        else if (line[0] == 'n') {
            int e = scan();
            printf("N scan=%d found=%lu\n", e, found);
        } else if (line[0] == 'e') {
            cyw43_arch_deinit();
            printf("E off=1\n");
        }
#if CYW_FIRMWARE_COMPRESSED
        else if (line[0] == 'd')
            start_damaged(strtoul(line + 1, NULL, 0));
#endif
    }
}
