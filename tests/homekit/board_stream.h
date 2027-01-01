// SPDX-License-Identifier: MIT
// Traffic for the tests: a TCP server for one connection that sends and receives as fast as it can. At its end it
// prints "stream sent=... received=... wrong=...", wrong: pieces with other bytes than expected
#pragma once

enum { BOARD_STREAM_PORT = 5001 };

int board_stream_open(void);  // after joining
void board_stream_turn(void);
