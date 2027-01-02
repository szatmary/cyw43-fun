// SPDX-License-Identifier: MIT
// In place of firmware/base/start.c and the ROM: the main loop, time, and the functions of the C library whose single accesses
// the Pico can see.
#define COMMON_DIGEST_FOR_OPENSSL
#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonDigest.h>
#include "cyw_chip.h"
#include "calls.h"
#include "second_stack.h"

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

// Less than on a board, as all else in the chip is larger here. It has to end before the log
void *cyw_rest(uint32_t *bytes) {
    static __attribute__((aligned(16))) uint8_t rest[256 * 1024];
    if (chip_address(rest) + sizeof rest > CYW_RAM_TOP)
        vb_fail("the memory for the blocks goes over the log");
    *bytes = sizeof rest;
    return rest;
}

// ---- Second stacks -------------------------------------------------------------------------------

static struct stack {  // 0: the one of the main loop
    uint32_t *top;     // of the one that the chip has in its place
    void *at;
    void (*work)(void);  // it has not begun yet
} stacks[3], *stack = stacks;

void change_stack(uint32_t **from, uint32_t *to) {
    void **here = &stack->at;
    *from = (uint32_t *)stack;
    stack = (struct stack *)to;
    void (*work)(void) = stack->work;
    stack->work = NULL;
    vb_switch_stack(here, work ? vb_chip_side_stack(stack - stacks) : stack->at, work);
}

uint32_t *new_stack(uint32_t *top, void (*work)(void)) {
    struct stack *s = stacks + 1;
    while (s->top && s->top != top)
        if (++s == stacks + 3)
            vb_fail("more than two stacks next to the one of the main loop");
    s->top = top, s->work = work;
    return (uint32_t *)s;
}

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

void chip_ROM_SHA256_BLOCKS(uintptr_t state, const void *data, uint32_t blocks, uint32_t zero) {
    CC_SHA256_CTX c;
    CC_SHA256_Init(&c);
    memcpy(c.hash, (void *)state, sizeof c.hash);
    CC_SHA256_Update(&c, data, blocks * 64);
    memcpy((void *)state, c.hash, sizeof c.hash);
}

// The schedule begins with the words of the key, as in the ROM, and has nothing else here
uint32_t chip_ROM_AES_KEY_ENCRYPT(uintptr_t schedule, const void *key, uint32_t bits) {
    for (uint32_t i = 0; i < bits / 32; i++)
        ((uint32_t *)schedule)[i] = __builtin_bswap32(((const uint32_t *)key)[i]);
    return 6 + bits / 32;
}

uint32_t chip_ROM_AES_KEY_DECRYPT(uintptr_t schedule, const void *key, uint32_t bits) {
    return chip_ROM_AES_KEY_ENCRYPT(schedule, key, bits);
}

static void aes(CCOperation what, uintptr_t key, uint32_t rounds, const void *from, void *to) {
    size_t n;
    uint8_t block[16];
    uint32_t words[8];
    for (uint32_t i = 0; i < rounds - 6; i++)
        words[i] = __builtin_bswap32(((const uint32_t *)key)[i]);
    if (CCCrypt(what, kCCAlgorithmAES, kCCOptionECBMode, words, (rounds - 6) * 4, NULL, from, 16, block, 16, &n))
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
