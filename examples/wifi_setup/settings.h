// Name and password of the home network in the flash of the Pico, not encrypted: whoever has the board can read them.
#pragma once
#include <stdbool.h>

typedef struct {
    char name[33], password[65];
} settings_t;

bool settings_load(settings_t *s);  // false = there are none
bool settings_save(const settings_t *s);
bool settings_forget(void);
