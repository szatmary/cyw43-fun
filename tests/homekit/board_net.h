// SPDX-License-Identifier: MIT
// Joins the network of the tests. Commands:
//   n my network, w my password   neither is ever printed
#pragma once
#include <stdbool.h>
#include "cyw_net.h"

void board_net_start(void);  // after the watchdog
bool board_net_command(const char *line);
void board_joined(const char *ip);  // of the caller: prints "open ..."
