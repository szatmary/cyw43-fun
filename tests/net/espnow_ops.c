#include "espnow_ops.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cyw_net.h"
#include "espnow.h"
#include "ops.h"

static uint32_t bytes_of(const char *digits, uint8_t *to, uint32_t most) {
    uint32_t n = strlen(digits) / 2;
    for (uint32_t i = 0; i < n && i < most; i++) {
        char two[3] = {digits[2 * i], digits[2 * i + 1]};
        to[i] = strtoul(two, NULL, 16);
    }
    return n;
}

// channel. Also tells the address of the board, which the other side needs
static void do_start(char **a, int n) {
    cyw_net_info_t i;
    if (cyw_net_info(&i) < 0) {
        ops_errno("");
        return;
    }
    ops_ok("channel=%lu mac=%02x%02x%02x%02x%02x%02x", (unsigned long)espnow_start(ops_number(a[0])), i.mac[0], i.mac[1], i.mac[2],
           i.mac[3], i.mac[4], i.mac[5]);
}

// to data [times], all in hexadecimal digits. The result of the last one that failed, and how many did
static void do_send(char **a, int n) {
    uint8_t to[6], data[ESPNOW_MOST + 1];
    uint32_t bytes = bytes_of(a[1], data, sizeof data), times = n > 2 ? ops_number(a[2]) : 1, failed = 0;
    int result = ESPNOW_OK;
    bytes_of(a[0], to, 6);
    for (uint32_t i = 0; i < times; i++) {
        int r = espnow_send(to, data, bytes);
        if (r != ESPNOW_OK)
            result = r, failed++;
    }
    ops_ok("result=%d failed=%lu", result, (unsigned long)failed);
}

static void do_receive(char **a, int n) {
    static char text[2 * ESPNOW_MOST + 1];
    espnow_t m;
    if (!espnow_receive(&m)) {
        ops_ok("none lost=%lu", (unsigned long)espnow_lost);
        return;
    }
    text[0] = 0;
    for (uint32_t i = 0; i < m.bytes; i++)
        snprintf(text + 2 * i, 3, "%02x", m.data[i]);
    ops_ok("from=%02x%02x%02x%02x%02x%02x dbm=%d proven=%d data=%s", m.from[0], m.from[1], m.from[2], m.from[3], m.from[4],
           m.from[5], m.dbm, m.proven, text);
}

static const command_t commands[] = {
    {"start", 1, do_start},
    {"send", 2, do_send},
    {"receive", 0, do_receive},
    {NULL, 0, NULL},
};

void espnow_command(char **word, int count) {
    ops_choose(commands, word, count);
}
