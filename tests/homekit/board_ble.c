// SPDX-License-Identifier: MIT
// board.c over Bluetooth LE, which needs no commands of its own. CMakeLists.txt builds it without Wi-Fi, or next
// to TCP/IP
#include <stdio.h>
#include "board.h"
#include "cyw/host.h"
#include "cyw_bt.h"
#include "program.h"

int board_start(void) {
    const cyw_bt_config_t config = {.name = "HomeKit test", .io = CYW_BT_NO_INPUT_OUTPUT};
    int e = cyw_bt_start(&config);
    if (!e && board_open() < 0)
        printf("no HomeKit: errno %d\n", errno);
    return e;
}

bool board_command(const char *line) {
    return false;
}

void board_print_chip(void) {
    bt_health_t h;
    uint8_t a[6];
#if CYW_NET_BLUETOOTH
    printf("chip_free=%lu chip_program=%lu ", cyw_wifi_free(), CYW_BT_PROGRAM.total);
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
