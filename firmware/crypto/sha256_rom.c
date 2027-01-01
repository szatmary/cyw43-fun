// SPDX-License-Identifier: MIT
#include "cyw_chip.h"
#include "rom.h"
#include "sha256.h"

void sha256_blocks(uint32_t state[8], const uint32_t *data, uint32_t blocks) {
    CYW_ROM(ROM_SHA256_BLOCKS, (uintptr_t)state, data, blocks, 0);
}
