// SPDX-License-Identifier: MIT
// In place of firmware/base/start.c and the ROM: the main loop, time, and the functions of the C library whose single accesses
// the Pico can see.
#define COMMON_DIGEST_FOR_OPENSSL
#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonDigest.h>
#include "cyw_chip.h"
#include "calls.h"

extern const char data_start __asm("segment$start$__DATA");

uint32_t chip_address(const volatile void *pointer) {
    size_t at = (const volatile char *)pointer - &data_start;
    if (at >= CYW_RAM_TOP - VB_PROGRAM)
        vb_fail("%p is not in the RAM of the chip", (const void *)pointer);
    return at + VB_PROGRAM;
}

// ---- Time ----------------------------------------------------------------------------------------

uint32_t cyw_time_us(void) {
    return vb_us();
}

uint32_t cyw_time_ms(void) {
    return vb_us() / 1000;
}

void cyw_timer(uint32_t us, void (*handler)(void)) {
    vb_chip_timer(us, handler);
}

// The stack is not in the RAM of the chip here
uint32_t cyw_stack_left(void) {
    return 4096;
}

void cyw_stack_mark(void) {}

// ---- C library -----------------------------------------------------------------------------------

void *memcpy(void *to, const void *from, size_t n) {  // whole words as in start.c
    uint8_t *a = to;
    const uint8_t *b = from;
    if (!(((uintptr_t)a | (uintptr_t)b) & 3))
        for (; n >= 4; n -= 4, a += 4, b += 4)
            *(volatile uint32_t *)a = *(const volatile uint32_t *)b;
    while (n--)
        *(volatile uint8_t *)a++ = *b++;
    return to;
}

void *memset(void *to, int value, size_t n) {
    uint8_t *a = to;
    for (; n && ((uintptr_t)a & 3); n--)
        *(volatile uint8_t *)a++ = value;
    for (; n >= 4; n -= 4, a += 4)
        *(volatile uint32_t *)a = (uint8_t)value * 0x01010101u;
    while (n--)
        *(volatile uint8_t *)a++ = value;
    return to;
}

// ---- ROM -----------------------------------------------------------------------------------------

_Static_assert(sizeof(CC_MD5_CTX) <= 104 && sizeof(CC_SHA1_CTX) <= 104, "the room that the callers have for the ROM");
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

void chip_ROM_MD5_INIT(uintptr_t context) {
    CC_MD5_Init((CC_MD5_CTX *)context);
}

void chip_ROM_MD5_UPDATE(uintptr_t context, const void *data, uint32_t bytes) {
    CC_MD5_Update((CC_MD5_CTX *)context, data, bytes);
}

void chip_ROM_MD5_FINAL(uintptr_t digest, void *context) {
    CC_MD5_Final((uint8_t *)digest, context);
}

void chip_ROM_SHA1_INIT(uintptr_t context) {
    CC_SHA1_Init((CC_SHA1_CTX *)context);
}

void chip_ROM_SHA1_UPDATE(uintptr_t context, const void *data, uint32_t bytes) {
    CC_SHA1_Update((CC_SHA1_CTX *)context, data, bytes);
}

void chip_ROM_SHA1_FINAL(uintptr_t context, void *digest) {
    CC_SHA1_Final(digest, (CC_SHA1_CTX *)context);
}

// The schedule is only the key here
uint32_t chip_ROM_AES_KEY_ENCRYPT(uintptr_t schedule, const void *key, uint32_t bits) {
    memcpy((void *)schedule, key, bits / 8);
    return 6 + bits / 32;
}

uint32_t chip_ROM_AES_KEY_DECRYPT(uintptr_t schedule, const void *key, uint32_t bits) {
    return chip_ROM_AES_KEY_ENCRYPT(schedule, key, bits);
}

static void aes(CCOperation what, uintptr_t key, uint32_t rounds, const void *from, void *to) {
    size_t n;
    uint8_t block[16];
    if (CCCrypt(what, kCCAlgorithmAES, kCCOptionECBMode, (const void *)key, (rounds - 6) * 4, NULL, from, 16, block, 16, &n))
        vb_fail("AES");
    memcpy(to, block, sizeof block);
}

void chip_ROM_AES_ENCRYPT(uintptr_t schedule, uint32_t rounds, const void *from, void *to) {
    aes(kCCEncrypt, schedule, rounds, from, to);
}

void chip_ROM_AES_DECRYPT(uintptr_t schedule, uint32_t rounds, const void *from, void *to) {
    aes(kCCDecrypt, schedule, rounds, from, to);
}

// ---- Main loop -----------------------------------------------------------------------------------

static uint32_t run_command(void) {
    uint32_t command = CYW_BOX->cmd, arg[4];
    for (int i = 0; i < 4; i++)
        arg[i] = CYW_BOX->arg[i];
    if (command < VB_PROGRAM || command >= VB_PROGRAM + chip_call_count)
        vb_fail("the Pico calls function 0x%x", command);
    return chip_calls[command - VB_PROGRAM](arg);
}

void vb_main(void) {  // as start() and main_loop() in start.c
    cyw_setup();
    CYW_BOX->state = CYW_ALIVE;
    for (uint32_t last = 0, n = 0; CYW_BOX->state == CYW_ALIVE;) {
        uint32_t seq = CYW_BOX->seq;
        if (seq != last) {
            last = seq;
            CYW_BOX->result = run_command();
            CYW_BOX->done = seq;
        } else {
            cyw_loop();
        }
        CYW_BOX->beat = ++n;
    }
}
