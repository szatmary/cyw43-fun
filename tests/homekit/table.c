// SPDX-License-Identifier: MIT
// Writes the table of accessory.h as the Pico gives it to the chip, for tests/homekit_ble.py
#include <stdio.h>
#include "accessory.h"

int main(void) {
    hk_table_t table;
    return homekit_table(&accessory, &table) || fwrite(&table, sizeof table, 1, stdout) != 1;
}
