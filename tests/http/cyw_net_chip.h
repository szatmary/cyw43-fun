// SPDX-License-Identifier: MIT
// The calls of the chip that http.c uses, in driver.c. For the Pico this file is made from chip/net.c.
#pragma once
#include "cyw_net_types.h"

int cyw_net_chip_take(uint32_t i, int *r);
int cyw_net_chip_connect(uint32_t i, uint32_t ip, uint32_t port, int *r);
int cyw_net_chip_option(uint32_t i, uint32_t what, bool on, int *r);
int cyw_net_chip_end(uint32_t i, int *r);
int cyw_net_chip_reset(uint32_t i, int *r);
int cyw_net_chip_close(uint32_t i, int *r);
