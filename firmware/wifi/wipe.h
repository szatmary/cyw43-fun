// Zeros over what is secret, also where the compiler sees that nobody reads it again
#pragma once
#include <stdint.h>
#include <string.h>

static inline void wipe(void *p, uint32_t bytes) {
    memset(p, 0, bytes);
    __asm volatile("" ::: "memory");
}
