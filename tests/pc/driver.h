// SPDX-License-Identifier: MIT
#pragma once
#include <stdint.h>
extern uint16_t driver_port;  // where http_listen() listens
int driver_events(int fd);    // as from cyw_poll(), without waiting
void driver_busy(uint32_t ms);  // the Pico does something else, the chip goes on
