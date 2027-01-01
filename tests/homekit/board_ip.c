// SPDX-License-Identifier: MIT
// board.c over Wi-Fi. Its commands:
//   n my network, w my password   joins and opens the accessory. Neither is ever printed
#include <stdio.h>
#include <string.h>
#include "board.h"
#include "cyw/program.h"
#include "cyw_net_chip.h"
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
    if (e) {
        printf("not joined: %s\n", strerror(errno));
        return;
    }
    int fd = board_open();
    if (fd < 0)
        printf("no HomeKit: %s\n", strerror(errno));
    else
        printf("open %s %d\n", inet_ntop(AF_INET, &info.ip, ip, sizeof ip), homekit_paired(fd));
}

int board_start(void) {
    static repeating_timer_t timer;
    add_repeating_timer_ms(500, feed, NULL, &timer);
    return cyw_net_start();
}

bool board_command(const char *line) {
    static char ssid[33];
    if (!strncmp(line, "n ", 2))
        snprintf(ssid, sizeof ssid, "%s", line + 2);
    else if (!strncmp(line, "w ", 2))
        join(ssid, line + 2);
    else
        return false;
    return true;
}

void board_print_chip(void) {
    net_health_t h;
    if (cyw_net_chip_read_health(&h)) {
        printf("no_answer=1 ");
        return;
    }
    printf("chip_free=%lu chip_program=%lu chip_stack=%lu longest_us=%lu no_room=%lu no_send=%lu lwip_assert=%lu ",
           cyw_wifi_free(), cyw_net_chip.total, h.stack_left, h.longest_us, h.no_room, h.no_send, h.lwip_assert);
    h.longest_us = 0;
    cyw_net_chip_write_health(&h);
}
