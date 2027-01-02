// What firmware/wifi takes from the chip for its calculations, for programs of the PC that are loaded by Python (station.c, point.c):
// AES and SHA-1 come from there, and a calculation beside the main loop runs to its end at once
#pragma once
#include <stdbool.h>
#include <stdint.h>

typedef struct {
    void (*hmac)(const uint8_t *key, uint32_t n, const uint8_t *p, uint32_t bytes, uint8_t *out);
    void (*aes)(const uint8_t *key, uint8_t *block, bool back);
} off_chip_t;

void off_chip_begin(const off_chip_t *python);
