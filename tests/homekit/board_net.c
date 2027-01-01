// SPDX-License-Identifier: MIT
#include "board_net.h"
#include <stdio.h>
#include <string.h>
#include "hardware/watchdog.h"
#include "pico/stdlib.h"

static absolute_time_t joins_until;  // this takes longer than the watchdog allows

static bool feed(repeating_timer_t *t) {
    if (!time_reached(joins_until))
        watchdog_update();
    return true;
}

static void join(const char *ssid, const char *password) {
    cyw_net_info_t info;
    char ip[INET_ADDRSTRLEN];
    joins_until = make_timeout_time_ms(40000);
    int e = cyw_net_join(ssid, password, 30000) || cyw_net_info(&info);
    joins_until = nil_time;
    if (e)
        printf("not joined: %s\n", strerror(errno));
    else
        board_joined(inet_ntop(AF_INET, &info.ip, ip, sizeof ip));
}

void board_net_start(void) {
    static repeating_timer_t timer;
    add_repeating_timer_ms(500, feed, NULL, &timer);
}

bool board_net_command(const char *line) {
    static char ssid[33];
    if (!strncmp(line, "n ", 2))
        snprintf(ssid, sizeof ssid, "%s", line + 2);
    else if (!strncmp(line, "w ", 2))
        join(ssid, line + 2);
    else
        return false;
    return true;
}
