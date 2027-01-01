// SPDX-License-Identifier: MIT
// The storage of the pairings for program.c and program_ble.c: a file. Commands:
//   store good|bad|waits   how saving works from now on. waits: nobody does it
//   store fail <n>         the n-th from now on fails, the others work
//   store slow             the next one takes until "store end good" or "store end bad"
//   saves                  how often it was saved
//   same                   1 = what the engine uses is what is in the file
#pragma once
#include "hk.h"

void store_load(const char *path, hk_store_t *store);
bool store_command(const hk_t *hk, const char *line);  // true = it was for this, and has its answer
void store_turn(hk_t *hk, uint32_t now_ms);
