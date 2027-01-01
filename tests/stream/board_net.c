// SPDX-License-Identifier: MIT
#include "board_net.h"
#include <stdio.h>
#include <string.h>
#include "hardware/watchdog.h"
#include "pico/cyw43_arch.h"
#include "pico/stdlib.h"
#include "socket.h"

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

// From the interrupt of the driver to board_net_turn()
static struct {
    uint32_t type, status, reason, flags, ms;
} events[16];
static volatile uint32_t events_in, events_out;

static void watch(const cyw43_async_event_t *e) {
    if (e->event_type == CYW43_EV_ESCAN_RESULT)
        return;
    uint32_t i = events_in % count_of(events);
    events[i].type = e->event_type;
    events[i].status = e->status;
    events[i].reason = e->reason;
    events[i].flags = e->flags;
    events[i].ms = to_ms_since_boot(get_absolute_time());
    __compiler_memory_barrier();
    events_in++;
}

static const char *name_of(uint32_t type) {
    switch (type) {
    case CYW43_EV_DEAUTH:
    case CYW43_EV_DEAUTH_IND:
        return "deauth";
    case CYW43_EV_DISASSOC:
    case CYW43_EV_DISASSOC_IND:
        return "disassoc";
    case CYW43_EV_LINK:
        return "link";
    case CYW43_EV_PSK_SUP:
        return "key";
    case CYW43_EV_ICV_ERROR:
        return "icv_error";
    }
    return "other";
}

void board_net_turn(void) {
    if (events_in - events_out > count_of(events)) {
        printf("wifi lost %lu events\n", events_in - events_out - count_of(events));
        events_out = events_in - count_of(events);
    }
    for (; events_out != events_in; events_out++) {
        uint32_t i = events_out % count_of(events);
        printf("wifi %s type=%lu status=%lu reason=%lu flags=%lu at %lu\n", name_of(events[i].type), events[i].type,
               events[i].status, events[i].reason, events[i].flags, events[i].ms);
    }
}

void board_net_start(void) {
    net_wifi_watch = watch;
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
