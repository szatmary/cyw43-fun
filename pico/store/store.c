// SPDX-License-Identifier: MIT
#include <errno.h>
#include <stdbool.h>
#include <string.h>
#include "cyw_store.h"
#include "hardware/flash.h"
#include "pico/flash.h"

_Static_assert(!(CYW_STORE_AT % FLASH_SECTOR_SIZE), "whole sectors only");

enum { MAGIC = 0x31545343, WAIT_MS = 1000, SPANS = 6 };

typedef struct {
    uint32_t magic, number, bytes;  // bytes: of the records, which follow
    uint32_t check;                 // of everything else
} head_t;

typedef struct {
    uint8_t kind, version;
    uint16_t bytes;  // of its data, which follows and is filled up to 4 bytes
} record_t;

typedef struct {
    const uint8_t *from;
    uint32_t bytes;
} span_t;

// A sector to write: its parts are in the memory and in the other sector, so that nothing needs a copy of 4 KB
typedef struct {
    uint32_t offset;
    span_t spans[SPANS];
} image_t;

extern char __flash_binary_end;

static const head_t *sector(int i) {
    return (const head_t *)(XIP_BASE + CYW_STORE_AT + i * FLASH_SECTOR_SIZE);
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

static uint32_t whole(const record_t *r) {
    return sizeof *r + ((r->bytes + 3) & ~3u);
}

// The record of a kind, or where the records end
static const record_t *find(const head_t *h, int kind) {
    const uint8_t *p = (const uint8_t *)(h + 1), *end = p + h->bytes;
    while (p < end && ((const record_t *)p)->kind != kind)
        p += whole((const record_t *)p);
    return (const record_t *)p;
}

static bool good(int i) {
    const head_t *h = sector(i);
    if (h->magic != MAGIC || h->bytes > FLASH_SECTOR_SIZE - sizeof *h ||
        h->check != crc32(crc32(0, h, offsetof(head_t, check)), h + 1, h->bytes))
        return false;
    uint32_t at = 0;  // the records end where the sector says
    while (at + sizeof(record_t) <= h->bytes)
        at += whole((const record_t *)((const uint8_t *)(h + 1) + at));
    return at == h->bytes;
}

// The sector that counts, -1 = none
static int newest(void) {
    bool a = good(0), b = good(1);
    if (a && b)
        return (int32_t)(sector(1)->number - sector(0)->number) > 0;
    return a ? 0 : b ? 1 : -1;
}

static bool has_room(void) {
    if ((uintptr_t)&__flash_binary_end <= (uintptr_t)sector(0))
        return true;
    errno = ENOSPC;
    return false;
}

int cyw_store_get(int kind, int version, void *data, size_t bytes) {
    if (!has_room())
        return -1;
    int i = newest();
    if (i < 0)
        return 0;
    const record_t *r = find(sector(i), kind);
    if ((const uint8_t *)r == (const uint8_t *)(sector(i) + 1) + sector(i)->bytes || r->version != version)
        return 0;
    if (r->bytes > bytes) {
        errno = EMSGSIZE;
        return -1;
    }
    memcpy(data, r + 1, r->bytes);
    return r->bytes;
}

static void write_image(void *arg) {
    const image_t *image = arg;
    const span_t *s = image->spans, *end = s + SPANS;
    uint8_t page[FLASH_PAGE_SIZE];
    uint32_t done = 0;  // of this span
    flash_range_erase(image->offset, FLASH_SECTOR_SIZE);
    for (uint32_t at = 0; s < end; at += FLASH_PAGE_SIZE) {
        uint32_t used = 0;
        while (s < end && used < FLASH_PAGE_SIZE) {
            uint32_t n = s->bytes - done < FLASH_PAGE_SIZE - used ? s->bytes - done : FLASH_PAGE_SIZE - used;
            memcpy(page + used, s->from + done, n);
            used += n;
            done += n;
            if (done == s->bytes) {
                s++;
                done = 0;
            }
        }
        memset(page + used, 0xff, FLASH_PAGE_SIZE - used);
        flash_range_program(image->offset + at, page, FLASH_PAGE_SIZE);
    }
}

static void erase(void *arg) {
    const uint32_t *range = arg;
    flash_range_erase(range[0], range[1]);
}

static int in_flash(void (*f)(void *), void *arg) {
    int e = flash_safe_execute(f, arg, WAIT_MS);
    if (e == PICO_OK)
        return 0;
    errno = e == PICO_ERROR_NOT_PERMITTED ? EPERM : EBUSY;
    return -1;
}

int cyw_store_set(int kind, int version, const void *data, size_t bytes) {
    static const uint8_t zeros[4];
    if (kind < 1 || kind > 255 || version < 0 || version > 255 || bytes > FLASH_SECTOR_SIZE) {
        errno = EINVAL;
        return -1;
    }
    if (!has_room())
        return -1;
    int last = newest(), to = last == 0;
    head_t h = {.magic = MAGIC, .number = 1};
    record_t r = {kind, version, bytes};
    const uint8_t *first = zeros, *end = zeros;  // the records so far
    if (last >= 0) {
        h.number = sector(last)->number + 1;
        first = (const uint8_t *)(sector(last) + 1);
        end = first + sector(last)->bytes;
    }
    const uint8_t *old = last < 0 ? end : (const uint8_t *)find(sector(last), kind), *next = old;
    if (old < end) {
        const record_t *was = (const record_t *)old;
        if (bytes && was->version == version && was->bytes == bytes && !memcmp(was + 1, data, bytes))
            return 0;
        next += whole(was);
    } else if (!bytes)
        return 0;
    image_t image = {.offset = CYW_STORE_AT + to * FLASH_SECTOR_SIZE,
                     .spans = {{(const uint8_t *)&h, sizeof h},
                               {first, old - first},
                               {(const uint8_t *)&r, bytes ? sizeof r : 0},
                               {data, bytes},
                               {zeros, -bytes & 3},
                               {next, end - next}}};
    for (int i = 1; i < SPANS; i++)
        h.bytes += image.spans[i].bytes;
    if (h.bytes > FLASH_SECTOR_SIZE - sizeof h) {
        errno = ENOSPC;
        return -1;
    }
    h.check = crc32(0, &h, offsetof(head_t, check));
    for (int i = 1; i < SPANS; i++)
        h.check = crc32(h.check, image.spans[i].from, image.spans[i].bytes);
    if (in_flash(write_image, &image))
        return -1;
    if (!good(to) || newest() != to) {  // the flash is worn out
        errno = EIO;
        return -1;
    }
    if (bytes || last < 0)
        return 0;
    uint32_t copy[] = {CYW_STORE_AT + last * FLASH_SECTOR_SIZE, FLASH_SECTOR_SIZE};
    return in_flash(erase, copy);  // or the secret would still be readable there
}

int cyw_store_erase(void) {
    if (!has_room())
        return -1;
    uint32_t both[] = {CYW_STORE_AT, 2 * FLASH_SECTOR_SIZE};
    return in_flash(erase, both);
}
