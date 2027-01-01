// SPDX-License-Identifier: MIT
// Between board.c and the part for one transport, board_ip.c or board_ble.c
#pragma once
#include <stdbool.h>
#include "cyw_homekit.h"

int board_open(void);  // opens the accessory and returns its file descriptor, or -1 and errno

int board_start(void);                 // starts the chip. 0 or an error of cyw_err_t
bool board_command(const char *line);  // false = it does not know this one
void board_turn(void);                 // in every round of the main loop
void board_print_chip(void);           // name=value and a space, several times; begins to measure again
