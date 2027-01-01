// The oscillator of an RP2040, for tests/random_native.py
#pragma once
#include <stdint.h>
typedef struct {
    uint32_t randombit;
} rosc_t;
rosc_t *next_bit(void);
#define rosc_hw next_bit()
