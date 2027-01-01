// SPDX-License-Identifier: MIT
// Joins the network of the tests. Commands:
//   n my network, w my password   neither is ever printed
// Each event of the connection to the access point is printed as "wifi <name> status=... reason=... flags=... at <ms>"
#pragma once
#include <stdbool.h>
#include "cyw_net.h"

void board_net_start(void);  // after the watchdog
bool board_net_command(const char *line);
void board_net_turn(void);
void board_joined(const char *ip);  // of the caller: prints "open ..."
