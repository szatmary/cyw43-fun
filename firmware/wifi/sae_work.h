// SPDX-License-Identifier: MIT
// The calculations of SAE beside the main loop, for join.c: one handshake at a time. Each of the first two calls starts one, and
// sae_work_round() goes on with it until it is done. A new one ends the one before
#pragma once
#include "sae.h"

extern sae_t sae;                  // not to be used while a calculation runs
extern sae_result_t sae_work_result;

void sae_work_begin(const char *name, const char *password, bool by_hash, const uint8_t ours[6], const uint8_t theirs[6]);
void sae_work_take_commit(const uint8_t *in, uint32_t bytes);
bool sae_work_round(void);  // true = it is not done yet
void sae_work_end(void);    // erases the handshake and its stack
void sae_work_forget(void);  // also what it knows of name and password. Before others come
