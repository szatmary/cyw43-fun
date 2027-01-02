// The time limit of a command of tests/net and tests/tls
#pragma once
#include <stdint.h>

void limit_begin(void);           // from now on a watchdog restarts the board some seconds after the limit, a crash or a hang
void limit_set(uint32_t seconds);  // from now on, until the next call
void limit_tell(void);            // what the radio, each connection and the memory are doing
