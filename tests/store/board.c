// SPDX-License-Identifier: MIT
// The store on a board, for tests/store_board.py: the Wi-Fi record as examples/wifi_setup keeps it. Commands in lines over USB:
// keep, then the name and the password in two lines, which are never printed; join, which uses what is kept; forget; restart;
// traces, then the same two lines: how often the password is anywhere in the flash, and the name from the store on.
#include <stdio.h>
#include <string.h>
#include "cyw/host.h"
#include "cyw_net.h"
#include "cyw_store.h"
#include "hardware/flash.h"
#include "hardware/watchdog.h"
#include "pico/stdlib.h"

static bool read_line(char *line, size_t size) {  // false = too long
    for (size_t n = 0;;) {
        int c = getchar();
        if (c == '\r')
            continue;
        if (c == '\n') {
            line[n < size ? n : 0] = 0;
            return n < size;
        }
        if (n < size)
            line[n] = c;
        n++;
    }
}

static void keep(void) {
    cyw_store_wifi_t wifi = {0};
    bool whole = read_line(wifi.name, sizeof wifi.name);
    whole &= read_line(wifi.password, sizeof wifi.password);
    if (!whole)
        printf("store too long\n");
    else if (cyw_store_set(CYW_STORE_WIFI, 1, &wifi, sizeof wifi))
        printf("store error %s\n", strerror(errno));
    else
        printf("store kept\n");
    memset(&wifi, 0, sizeof wifi);
}

static uint32_t times_in_flash(uint32_t from, const char *text) {
    size_t n = strlen(text);
    uint32_t times = 0;
    for (const char *p = (const char *)XIP_BASE + from, *end = (const char *)XIP_BASE + PICO_FLASH_SIZE_BYTES - n; n && p <= end; p++)
        times += *p == *text && !memcmp(p, text, n);
    return times;
}

static void traces(void) {
    static char name[34], password[66];  // not constants, which would be in the flash themselves
    bool whole = read_line(name, sizeof name);
    whole &= read_line(password, sizeof password);
    if (whole)
        // The password anywhere; the name from the store on, as a short one can be in the program by chance
        printf("store traces %lu\n", times_in_flash(CYW_STORE_AT, name) + times_in_flash(0, password));
    else
        printf("store too long\n");
    memset(name, 0, sizeof name);
    memset(password, 0, sizeof password);
}

static void join(void) {
    static bool started;
    cyw_store_wifi_t wifi;
    int n = cyw_store_get(CYW_STORE_WIFI, 1, &wifi, sizeof wifi), e = 0;
    if (n != sizeof wifi) {
        printf(n ? "store error %s\n" : "store none\n", strerror(errno));
        return;
    }
    if (!started && (e = cyw_net_start()))
        printf("store error start %s\n", cyw_strerror(e));
    else if (cyw_net_join(wifi.name, wifi.password, 30000))
        printf("store error join %s\n", strerror(errno));
    else
        printf("store joined\n");
    started |= !e;
    memset(&wifi, 0, sizeof wifi);
}

int main(void) {
    char line[16];
    stdio_init_all();
    for (;;) {
        if (!read_line(line, sizeof line))
            continue;
        if (!strcmp(line, "keep"))
            keep();
        else if (!strcmp(line, "join"))
            join();
        else if (!strcmp(line, "traces"))
            traces();
        else if (!strcmp(line, "forget"))
            printf(cyw_store_set(CYW_STORE_WIFI, 1, NULL, 0) ? "store error %s\n" : "store forgotten\n", strerror(errno));
        else if (!strcmp(line, "restart"))
            watchdog_reboot(0, 0, 10);
        else if (!strcmp(line, "hello"))
            printf("store here\n");
    }
}
