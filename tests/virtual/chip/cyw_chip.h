// SPDX-License-Identifier: MIT
// firmware/base/cyw_chip.h for a PC: what is assembler or a register there comes from the board here. build.py puts it
// before each source of the chip.
#pragma once
#include <string.h>
#include "../../../firmware/base/cyw_chip.h"
#include "../board.h"

#ifndef CYW_SCAN
#undef CYW_CALL
#define CYW_CALL(type, name, ...) type name(__VA_ARGS__); type name(__VA_ARGS__)
#endif
#undef CYW_BOX
#undef CYW_LOG
#undef CYW_ROM
#undef CYW_WIFI_ADDRESS
#undef REG16
#undef REG32
#define CYW_BOX ((volatile cyw_box_t *)(vb_ram + CYW_BOX_ADDR))
#define CYW_LOG ((volatile cyw_log_t *)(vb_ram + CYW_LOG_ADDR))

// A pointer has 64 bits here. In the RAM of the chip, where the Pico reads it, is the address that it has for the bus
uint32_t chip_address(const volatile void *pointer);
#define CYW_WIFI_ADDRESS(pointer) chip_address(pointer)

#define cyw_cycles  chip_cycles
#define cyw_wait_us chip_wait_us
#define cyw_lock    vb_chip_lock
#define cyw_unlock  vb_chip_unlock
#define cyw_sleep   vb_chip_sleep
#define cyw_signal  vb_chip_signal
static inline uint32_t chip_cycles(void) {
    return vb_ns() * 96 / 1000;
}
static inline void chip_wait_us(uint32_t us) {
    for (uint64_t end = vb_ns() + us * 1000ull; vb_ns() < end;) {
    }
}

// Only the MAC has registers here, see ../mac.c
#define REG16(address) (*(volatile uint16_t *)(vb_registers + ((address) - 0x18001000u)))
#define REG32(address) (*(volatile uint32_t *)(vb_registers + ((address) - 0x18001000u)))

#undef CYW_REST
#define CYW_REST __attribute__((used))

#define TIP_UNUSED vb_chip_unused  // ../../../firmware/ip/pool.c

#define CYW_ROM(function, ...) chip_##function(__VA_ARGS__)
void chip_ROM_MD5_INIT(uintptr_t context);
void chip_ROM_MD5_UPDATE(uintptr_t context, const void *data, uint32_t bytes);
void chip_ROM_MD5_FINAL(uintptr_t digest, void *context);
void chip_ROM_SHA1_INIT(uintptr_t context);
void chip_ROM_SHA1_UPDATE(uintptr_t context, const void *data, uint32_t bytes);
void chip_ROM_SHA1_FINAL(uintptr_t context, void *digest);
void chip_ROM_SHA256_BLOCKS(uintptr_t state, const void *data, uint32_t blocks, uint32_t zero);
uint32_t chip_ROM_AES_KEY_ENCRYPT(uintptr_t schedule, const void *key, uint32_t bits);
uint32_t chip_ROM_AES_KEY_DECRYPT(uintptr_t schedule, const void *key, uint32_t bits);
void chip_ROM_AES_ENCRYPT(uintptr_t schedule, uint32_t rounds, const void *from, void *to);
void chip_ROM_AES_DECRYPT(uintptr_t schedule, uint32_t rounds, const void *from, void *to);
