// SPDX-License-Identifier: MIT
#include "homekit_flash.h"
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include "hardware/flash.h"
#include "pico/flash.h"

_Static_assert(!(HOMEKIT_FLASH_OFFSET % FLASH_SECTOR_SIZE), "whole sectors only");

enum { MAGIC = 0x314b4843, WAIT_MS = 1000 };

typedef struct {
    uint32_t magic, number, bytes;
    uint32_t check;  // of everything else
} header_t;

typedef struct {
    header_t header;
    const uint8_t *data;
    uint32_t offset;
} record_t;

extern char __flash_binary_end;

static const uint8_t *sector(int i) {
    return (const uint8_t *)(XIP_BASE + HOMEKIT_FLASH_OFFSET + i * FLASH_SECTOR_SIZE);
}

static uint32_t crc32(uint32_t crc, const void *data, size_t bytes) {
    const uint8_t *p = data;
    crc = ~crc;
    while (bytes--) {
        crc ^= *p++;
        for (int i = 0; i < 8; i++)
            crc = crc >> 1 ^ (crc & 1 ? 0xedb88320 : 0);
    }
    return ~crc;
}

static uint32_t check_of(const header_t *h, const void *data) {
    return crc32(crc32(0, h, offsetof(header_t, check)), data, h->bytes);
}

static bool good(int i, size_t bytes) {
    const header_t *h = (const header_t *)sector(i);
    return h->magic == MAGIC && h->bytes == bytes && h->check == check_of(h, h + 1);
}

// The sector with the last record, -1 = none
static int newest(size_t bytes) {
    bool a = good(0, bytes), b = good(1, bytes);
    if (a && b)
        return (int32_t)(((const header_t *)sector(1))->number -
                         ((const header_t *)sector(0))->number) > 0;
    return a ? 0 : b ? 1 : -1;
}

static bool fits(size_t bytes) {
    bool room = (uintptr_t)&__flash_binary_end <= (uintptr_t)sector(0);
    if (room && bytes <= FLASH_SECTOR_SIZE - sizeof(header_t))
        return true;
    errno = ENOSPC;
    return false;
}

static int load(void *data, size_t bytes) {
    if (!fits(bytes))
        return -1;
    int i = newest(bytes);
    if (i < 0)
        return 0;
    memcpy(data, sector(i) + sizeof(header_t), bytes);
    return 1;
}

static void write_record(void *arg) {
    const record_t *r = arg;
    uint8_t page[FLASH_PAGE_SIZE];
    uint32_t all = sizeof r->header + r->header.bytes, used = sizeof r->header;
    flash_range_erase(r->offset, FLASH_SECTOR_SIZE);
    memcpy(page, &r->header, sizeof r->header);
    for (uint32_t at = 0; at < all; at += FLASH_PAGE_SIZE, used = 0) {
        uint32_t from = at + used - sizeof r->header, n = FLASH_PAGE_SIZE - used;
        n = n < r->header.bytes - from ? n : r->header.bytes - from;
        memcpy(page + used, r->data + from, n);
        memset(page + used + n, 0xff, FLASH_PAGE_SIZE - used - n);
        flash_range_program(r->offset + at, page, FLASH_PAGE_SIZE);
    }
}

static int save(const void *data, size_t bytes) {
    if (!fits(bytes))
        return -1;
    int last = newest(bytes), to = last == 0;
    record_t r = {.header = {.magic = MAGIC, .bytes = bytes}, .data = data};
    r.header.number = last < 0 ? 1 : ((const header_t *)sector(last))->number + 1;
    r.header.check = check_of(&r.header, data);
    r.offset = HOMEKIT_FLASH_OFFSET + to * FLASH_SECTOR_SIZE;
    int e = flash_safe_execute(write_record, &r, WAIT_MS);
    if (e != PICO_OK) {
        errno = e == PICO_ERROR_NOT_PERMITTED ? EPERM : EBUSY;
        return -1;
    }
    if (!good(to, bytes) || newest(bytes) != to) {  // the flash is worn out
        errno = EIO;
        return -1;
    }
    return 0;
}

const homekit_storage_t homekit_flash = {load, save};
