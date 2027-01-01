// SPDX-License-Identifier: MIT
// Saving in the flash, with a power cut at every possible byte: homekit_flash.c on memory that
// behaves like flash. Programming can only clear bits, and a cut in an erase leaves anything.
#include <errno.h>
#include <setjmp.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include "hardware/flash.h"
#include "homekit_flash.h"
#include "pico/flash.h"

enum { RECORD = 1100 };

uint8_t *mock_flash;
char __flash_binary_end;  // below the memory from mmap()
static jmp_buf power;
static int left = -1;  // bytes until the power cut, -1 = none
static bool forbidden;

static void must(bool good, const char *what) {
    if (!good) {
        fprintf(stderr, "%s\n", what);
        exit(1);
    }
}

static void use(void) {
    if (left >= 0 && !left--)
        longjmp(power, 1);
}

void flash_range_erase(uint32_t offset, size_t bytes) {
    must(!(offset % 4096) && !(bytes % 4096) && offset + bytes <= PICO_FLASH_SIZE_BYTES, "erase");
    for (size_t i = 0; i < bytes; i++) {
        use();
        mock_flash[offset + i] = rand();  // in between it can be anything
    }
    memset(mock_flash + offset, 0xff, bytes);
}

void flash_range_program(uint32_t offset, const uint8_t *data, size_t bytes) {
    must(!(offset % 256) && !(bytes % 256) && offset + bytes <= PICO_FLASH_SIZE_BYTES, "program");
    for (size_t i = 0; i < bytes; i++) {
        use();
        mock_flash[offset + i] &= data[i];
    }
}

int flash_safe_execute(void (*f)(void *), void *arg, uint32_t ms) {
    if (forbidden)
        return PICO_ERROR_NOT_PERMITTED;
    f(arg);
    return PICO_OK;
}

int main(void) {
    static uint8_t last[RECORD], next[RECORD], seen[RECORD];
    mock_flash =
        mmap(NULL, PICO_FLASH_SIZE_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    must(mock_flash != MAP_FAILED, "mmap");
    memset(mock_flash, 0xff, PICO_FLASH_SIZE_BYTES);
    must(homekit_flash.load(seen, RECORD) == 0, "something in empty flash");
    must(!homekit_flash.save(last, RECORD) && homekit_flash.load(seen, RECORD) == 1, "first");

    enum { ALL = 4096 + 5 * 256 };

    for (int cut = 0; cut <= ALL; cut++) {
        for (int i = 0; i < RECORD; i++)
            next[i] = rand();
        left = cut;
        bool whole = !setjmp(power);
        if (whole)
            must(!homekit_flash.save(next, RECORD), "save");
        left = -1;
        must(homekit_flash.load(seen, RECORD) == 1, "nothing after a power cut");
        must(whole == (cut == ALL), "the number of bytes");
        bool is_next = !memcmp(seen, next, RECORD);
        must(is_next || (!whole && !memcmp(seen, last, RECORD)),
             "neither the old record nor the new one");
        memcpy(last, seen, RECORD);
    }
    forbidden = true;
    must(homekit_flash.save(next, RECORD) == -1 && errno == EPERM, "the other core");
    must(homekit_flash.load(seen, 20) == 0, "a record of another size");
    must(homekit_flash.save(next, 4096) == -1 && errno == ENOSPC, "too long");
}
