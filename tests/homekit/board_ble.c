// SPDX-License-Identifier: MIT
// board.c over Bluetooth LE, which needs no commands of its own. CMakeLists.txt builds it without Wi-Fi, or next
// to TCP/IP
#include <stdio.h>
#include "board.h"
#include "cyw_bt.h"
#include "program.h"

int board_start(void) {
    const cyw_bt_config_t config = {.name = "HomeKit test", .io = CYW_BT_NO_INPUT_OUTPUT};
    int e = cyw_bt_start(&config);
    if (!e && board_open())
        printf("no HomeKit: errno %d\n", errno);
    return e;
}

bool board_command(const char *line) {
    return false;
}

void board_print_chip(void) {
    bt_health_t h;
    if (CHIP(_read_bt_health)(&h)) {
        printf("no_answer=1 ");
        return;
    }
    printf("chip_program=%lu bt_stack=%lu longest_us=%lu start_us=%lu hci_error=%lu ", CYW_BT_PROGRAM.total, h.stack_left,
           h.longest_us, h.start_us, h.hci_error);
    h.longest_us = 0;
    CHIP(_write_bt_health)(&h);
}
