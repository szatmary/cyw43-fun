#include <string.h>
#include "hardware/flash.h"
#include "pico/flash.h"
#include "pico/stdlib.h"
#include "settings.h"

// Not one of the last three sectors: BTstack and a workaround for the RP2350 use them
#define PLACE (PICO_FLASH_SIZE_BYTES - 4 * FLASH_SECTOR_SIZE)
#define MAGIC 0x31495746u

typedef union {
    struct {
        uint32_t magic;
        settings_t settings;
    };
    uint8_t bytes[FLASH_PAGE_SIZE];
} page_t;

static const page_t *stored(void) {
    return (const page_t *)(XIP_BASE + PLACE);
}

bool settings_load(settings_t *s) {
    page_t p = *stored();
    if (p.magic != MAGIC || p.settings.name[sizeof p.settings.name - 1] ||
        p.settings.password[sizeof p.settings.password - 1])
        return false;
    *s = p.settings;
    return true;
}

static void write(void *page) {
    flash_range_erase(PLACE, FLASH_SECTOR_SIZE);
    if (page)
        flash_range_program(PLACE, page, FLASH_PAGE_SIZE);
}

bool settings_save(const settings_t *s) {
    page_t p = {.magic = MAGIC, .settings = *s};
    bool good = flash_safe_execute(write, &p, 1000) == PICO_OK && !memcmp(stored(), &p, sizeof p);
    memset(&p, 0, sizeof p);
    return good;
}

bool settings_forget(void) {
    return flash_safe_execute(write, NULL, 1000) == PICO_OK && stored()->magic != MAGIC;
}
