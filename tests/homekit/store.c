// SPDX-License-Identifier: MIT
#include "store.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static enum { GOOD, BAD, WAITS, SLOW } how;
static enum { NOT_YET, ENDS_GOOD, ENDS_BAD } end;  // of the slow one
static const char *path;
static unsigned fails_at, saves;
static bool begun;
static hk_store_t copy;
static uint32_t number;

static void check(bool good) {
    if (good)
        return;
    perror(path);
    exit(1);
}

static bool read_file(hk_store_t *store) {
    FILE *f = fopen(path, "rb");
    if (!f)
        return false;
    check(fread(store, sizeof *store, 1, f) == 1);
    fclose(f);
    return true;
}

void store_load(const char *p, hk_store_t *store) {
    path = p;
    memset(store, 0, sizeof *store);
    read_file(store);
}

bool store_command(const hk_t *hk, const char *line) {
    static const char *const names[] = {"good", "bad", "waits", "slow"};
    char word[8];
    hk_store_t file;
    if (sscanf(line, "store end %7s", word) == 1) {
        end = word[0] == 'g' ? ENDS_GOOD : ENDS_BAD;
        printf("store");
    } else if (sscanf(line, "store fail %u", &fails_at) == 1) {
        how = GOOD;
        printf("store");
    } else if (sscanf(line, "store %7s", word) == 1) {
        for (int i = 0; i < 4; i++)
            if (!strcmp(word, names[i]))
                how = i;
        printf("store");
    } else if (!strncmp(line, "saves", 5)) {
        printf("%u", saves);
    } else if (!strncmp(line, "same", 4)) {
        printf("%d", read_file(&file) && !memcmp(&file, &hk->store, sizeof file));
    } else {
        return false;
    }
    return true;
}

// As the Pico does it, in parts
static void begin(const hk_t *hk) {
    enum { PART = 100 };

    number = hk->store_wanted;
    for (uint32_t at = 0; at < sizeof copy; at += PART)
        hk_store_copy(hk, at, (uint8_t *)&copy + at, sizeof copy - at < PART ? sizeof copy - at : PART);
    begun = true;
}

static void finish(hk_t *hk, bool good, uint32_t now) {
    if (good) {
        FILE *f = fopen(path, "wb");
        check(f && fwrite(&copy, sizeof copy, 1, f) == 1 && !fclose(f));
        saves++;
    }
    begun = false;
    hk_store_result(hk, number, !good, now);
}

void store_turn(hk_t *hk, uint32_t now) {
    if (!begun) {
        if (how == WAITS || !hk_store_waits(hk))
            return;
        begin(hk);
    }
    if (how == SLOW) {
        if (end == NOT_YET)
            return;
        how = GOOD;
        bool good = end == ENDS_GOOD;
        end = NOT_YET;
        finish(hk, good, now);
        return;
    }
    bool fails = how == BAD || (fails_at && !--fails_at);
    finish(hk, !fails, now);
}
