// SPDX-License-Identifier: MIT
// board.c over Bluetooth LE. CMakeLists.txt builds it without Wi-Fi, or next to TCP/IP: then it has the commands of
// board_net.h and, after joining, the server of board_stream.h
#include <stdio.h>
#include "board.h"
#include "cyw/host.h"
#include "cyw_bt.h"
#include "program.h"
#if CYW_NET_BLUETOOTH
#include <string.h>
#include "board_net.h"
#include "board_stream.h"
#include "cyw_net_chip.h"
#endif

int board_start(void) {
    const cyw_bt_config_t config = {.name = "HomeKit test", .io = CYW_BT_NO_INPUT_OUTPUT};
#if CYW_NET_BLUETOOTH
    board_net_start();
#endif
    int e = cyw_bt_start(&config);
    if (!e && board_open() < 0)
        printf("no HomeKit: errno %d\n", errno);
    return e;
}

#if CYW_NET_BLUETOOTH
void board_joined(const char *ip) {
    if (board_stream_open())
        printf("no stream: %s\n", strerror(errno));
    else
        printf("open %s\n", ip);
}

bool board_command(const char *line) {
    return board_net_command(line);
}

void board_turn(void) {
    board_net_turn();
    board_stream_turn();
}
#else
bool board_command(const char *line) {
    return false;
}

void board_turn(void) {
}
#endif

void board_print_chip(void) {
    bt_health_t h;
    uint8_t a[6];
#if CYW_NET_BLUETOOTH
    net_health_t n;
    if (cyw_net_chip_read_health(&n)) {
        printf("no_answer=1 ");
        return;
    }
    printf("chip_free=%lu chip_program=%lu no_room=%lu no_send=%lu lwip_assert=%lu ", cyw_wifi_free(),
           CYW_BT_PROGRAM.total, n.no_room, n.no_send, n.lwip_assert);
#endif
    if (CHIP(_read_bt_health)(&h)) {
        printf("no_answer=1 ");
        return;
    }
    if (!cyw_bt_address(a))
        printf("address=%02x%02x%02x%02x%02x%02x ", a[0], a[1], a[2], a[3], a[4], a[5]);
    printf("bt_stack=%lu longest_us=%lu start_us=%lu hci_in=%lu hci_out=%lu hci_error=%lu ", h.stack_left,
           h.longest_us, h.start_us, h.hci_in, h.hci_out, h.hci_error);
    h.longest_us = 0;
    CHIP(_write_bt_health)(&h);
}
