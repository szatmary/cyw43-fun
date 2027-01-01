// SPDX-License-Identifier: MIT
// The program in the chip that has Bluetooth in it: the one of cmake/net.cmake, or cyw_bt_chip, which has
// nothing else. CHIP(_bt_open)(&r) calls its function bt_open().
#pragma once
#include "cyw/program.h"
#if CYW_NET_BLUETOOTH
#include "cyw_net_chip.h"
#define CYW_BT_PROGRAM cyw_net_chip
#else
#include "cyw_bt_chip.h"
#define CYW_BT_PROGRAM cyw_bt_chip
#endif
#define CHIP_JOIN2(a, b) a##b
#define CHIP_JOIN(a, b)  CHIP_JOIN2(a, b)
#define CHIP(name)       CHIP_JOIN(CYW_BT_PROGRAM, name)

// with_net.c or alone.c: starts it and the Bluetooth firmware. 0, or an error of cyw_err_t. The
// address is the one that the device gets, first byte of the text first.
int cyw_bt_program_start(uint8_t address[6]);
int cyw_bt_adopt(int slot);  // bt.c: gives a slot that the chip has taken a file descriptor
