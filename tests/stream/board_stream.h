// SPDX-License-Identifier: MIT
// Traffic for the tests: a TCP server for one connection that sends and receives as fast as it can. At its end it
// prints "stream sent=... received=... wrong=...", wrong: pieces with other bytes than expected.
// Each time without progress in one direction for 100 ms or more prints "pause in|out <ms>"
#pragma once

enum { BOARD_STREAM_PORT = 5001 };

int board_stream_open(void);  // after joining, also again
void board_stream_turn(void);
