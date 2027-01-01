// What tests/net/rekey_chip.c and rekey.c share
#pragma once
#include <stdint.h>

enum { REKEY_GROUP = 1, REKEY_PAIR = 2 };

typedef struct {
    uint32_t group, pair;  // renewals
    uint32_t unanswered;   // devices that did not finish one
    uint32_t devices;      // in the last one
    uint32_t index;        // of the group key in use
} rekey_count_t;
