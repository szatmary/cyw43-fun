// SPDX-License-Identifier: MIT
// board.c over Wi-Fi, with the commands of board_net.h. Joining opens the accessory
#include <stdio.h>
#include <string.h>
#include "board.h"
#include "board_net.h"
#include "cyw/program.h"
#include "cyw_net_chip.h"

void board_joined(const char *ip) {
    int fd = board_open();
    if (fd < 0)
        printf("no HomeKit: %s\n", strerror(errno));
    else
        printf("open %s %d\n", ip, homekit_paired(fd));
}

int board_start(void) {
    board_net_start();
    return cyw_net_start();
}

bool board_command(const char *line) {
    return board_net_command(line);
}

void board_turn(void) {
    board_net_turn();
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
