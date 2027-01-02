// What firmware/sockets/tight.c needs of the chip, for a program on a PC
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#define CYW_CALL(type, name, ...) type chip_##name(__VA_ARGS__)  // as on the Pico
#define CYW_SHARED(type, name) type name
#define CYW_ROM(function, ...) pc_##function(__VA_ARGS__)
#define CYW_BOX (&box)
#define CYW_WIFI_ADDRESS(pointer) ((uint32_t)(uintptr_t)(pointer))

static struct {
    uint32_t seq, done;
} box;
static uint32_t now_ms, digests;

static inline void pc_ROM_MD5_INIT(uintptr_t context) {}
static inline void pc_ROM_MD5_UPDATE(uintptr_t context, const void *data, uint32_t bytes) {}
static inline void pc_ROM_MD5_FINAL(uintptr_t to, const void *context) {  // only different ones, nobody attacks here
    for (int i = 0; i < 4; i++)
        ((uint32_t *)to)[i] = ++digests * 2654435761u;
}
static inline uint32_t cyw_time_ms(void) { return now_ms; }
static inline uint32_t cyw_time_us(void) { return now_ms * 1000; }
static inline uint32_t cyw_cycles(void) { return now_ms; }
static inline uint32_t cyw_lock(void) { return 0; }
static inline void cyw_unlock(uint32_t was) {}
static inline void cyw_sleep(void) {}
uint32_t cyw_stack_left(void);
#define CYW_REST __attribute__((used))
void *cyw_rest(uint32_t *bytes);
static inline void cyw_timer(uint32_t us, void (*handler)(void)) {}
