// SPDX-License-Identifier: MIT
#pragma once
#include "cyw_bt_types.h"

#include "cyw_bt_bonds.h"

// The keys of bonded devices between the chip and the program, which keeps them: see cyw_bt_bonds_t. What the chip has is
// read and written with the functions of its program.
int cyw_bt_keys_load(const cyw_bt_bonds_t *bonds);  // program to chip, NULL = there are none. 0, or -1 and errno
int cyw_bt_keys_keep(void);  // chip to program, if they have changed and the chip is done with it
