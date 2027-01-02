// SPDX-License-Identifier: MIT
#include "sae_work.h"
#include <string.h>
#include "../base/side.h"
#include "wipe.h"
#include "wpa_parts.h"

enum { STACK = 3072 };

sae_t sae;
sae_result_t sae_work_result;
static side_work_t side;
static uint32_t stack[STACK / 4] __attribute__((aligned(8)));
static void (*work)(void);  // NULL = done
static struct {
    char name[33], password[64];
    uint8_t ours[6], theirs[6];
    bool by_hash;
    uint8_t commit[SAE_COMMIT_MOST];
    uint32_t bytes;
} in;
static uint8_t point[SAE_POINT];  // of name and password, so a second join has less to do
static bool pointed;

int sae_random(uint8_t *to, unsigned bytes) {
    uint8_t r[32];
    for (unsigned i = 0; i < bytes; i++) {
        if (!(i % sizeof r))
            wpa_random(r);
        to[i] = r[i % sizeof r];
    }
    wipe(r, sizeof r);
    return 1;
}

static void begin(void) {
    if (in.by_hash && !pointed) {
        sae_hash(in.name, in.password, point);
        pointed = true;
    }
    const void *secret = in.by_hash ? (const void *)point : in.password;
    sae_work_result = sae_begin(&sae, in.by_hash, secret, in.ours, in.theirs) ? SAE_GOOD : SAE_BAD;
}

static void take_commit(void) {
    sae_work_result = sae_take_commit(&sae, in.commit, in.bytes);
}

static void run(void) {
    work();
    work = NULL;
    side_wait();  // and never back: the next one begins the stack again
}

static void start(void (*w)(void)) {
    work = w;
    side_begin(&side, stack, sizeof stack, run);
}

void sae_work_begin(const char *name, const char *password, bool by_hash, const uint8_t ours[6], const uint8_t theirs[6]) {
    strncpy(in.name, name, sizeof in.name - 1), strncpy(in.password, password, sizeof in.password - 1);
    memcpy(in.ours, ours, 6), memcpy(in.theirs, theirs, 6);
    in.by_hash = by_hash;
    start(begin);
}

void sae_work_take_commit(const uint8_t *data, uint32_t bytes) {
    in.bytes = bytes < sizeof in.commit ? bytes : sizeof in.commit;
    memcpy(in.commit, data, in.bytes);
    start(take_commit);
}

bool sae_work_round(void) {
    if (work)
        side_go(&side);
    return work;
}

void sae_work_end(void) {
    work = NULL;
    side_end(&side);
    wipe(&sae, sizeof sae);
}

void sae_work_forget(void) {
    sae_work_end();
    wipe(&in, sizeof in), wipe(point, sizeof point);
    pointed = false;
}
