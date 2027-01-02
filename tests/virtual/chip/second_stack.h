// SPDX-License-Identifier: MIT
// firmware/base/second_stack.h for a PC, whose compiler needs more room than such a stack has: each gets another one
#pragma once
#include <stdint.h>

void change_stack(uint32_t **from, uint32_t *to);
uint32_t *new_stack(uint32_t *top, void (*work)(void));
