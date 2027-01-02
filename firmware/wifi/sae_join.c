// SPDX-License-Identifier: MIT
#include "sae_join.h"
#include <stdio.h>
#include <string.h>
#include "../radio/radio.h"
#include "sae_work.h"

enum { FRONT = 6, SAE = 3 };  // bytes before a commit or confirm: the algorithm, the number of the message, the status
enum { COMMIT = 1, CONFIRM = 2 };
// An access point has to calculate, too, and one that is a small chip may need most of a second
enum { ANSWER_US = 1000000, TRIES = 3 };
enum { MOVE_US = 600000 };  // for the first answer, of one try. That of the vendor firmware took up to 350 ms

static enum { NOTHING, PREPARES, WAIT_COMMIT, CALCULATES, WAIT_CONFIRM, DONE, FAILED } state;
static bool by_hash, hurry;  // hurry: give it up soon, as it has not answered yet
static bool due;  // due: a message has to go out, the one of this state
static uint32_t sent_at, tries;
static uint8_t token[SAE_TOKEN];
static uint32_t token_bytes;
static uint8_t early[SAE_CONFIRM];  // the confirm of an access point that sends it right behind its commit, while we still calculate
static bool came_early;

static void go(int s) {
    state = s, tries = 0;
    due = s == WAIT_COMMIT || s == WAIT_CONFIRM;
}

static void fail(const char *why) {
    printf("WPA3: %s\n", why);
    state = FAILED;
}

static void take_confirm(const uint8_t *in, uint32_t bytes) {
    if (sae_take_confirm(&sae, in, bytes))
        go(DONE);
    else
        fail("no proof, is the password right?");
}

void sae_join_begin(const char *name, const char *password, bool hash, bool moves, const uint8_t ours[6], const uint8_t theirs[6]) {
    by_hash = hash, hurry = moves, token_bytes = 0;
    sae_work_begin(name, password, hash, ours, theirs);
    go(PREPARES);
}

static void send(void) {
    uint8_t f[FRONT + SAE_COMMIT_MOST] = {SAE, 0, state == WAIT_COMMIT ? COMMIT : CONFIRM};
    uint32_t n = SAE_CONFIRM;
    if (state == WAIT_COMMIT) {
        f[4] = by_hash ? SAE_BY_HASH : 0;
        n = sae_commit(&sae, token, token_bytes, f + FRONT);
    } else
        sae_confirm(&sae, f + FRONT);
    if (!sae_join_send(f, FRONT + n))
        return;
    due = false, sent_at = radio_us(), tries++;
    if (state == WAIT_CONFIRM && came_early) {  // now it has ours, too
        came_early = false;
        take_confirm(early, sizeof early);
    }
}

static void take_token(const uint8_t *in, uint32_t bytes) {
    const uint8_t *t = sae_token(by_hash, in, bytes, &token_bytes);
    if (!t)
        return;
    memcpy(token, t, token_bytes);
    due = tries < TRIES;
}

void sae_join_frame(const uint8_t *in, uint32_t bytes) {
    if (bytes < FRONT || in[1] || in[3])
        return;
    uint32_t message = in[2], status = in[4] | in[5] << 8;
    if (in[0] != SAE) {  // the vendor firmware does so when it believes that we are still in the network
        if (!in[0] && message == 2 && state == WAIT_COMMIT)
            fail("it answers without SAE");
        return;
    }
    in += FRONT, bytes -= FRONT;
    hurry = false;
    if (state == WAIT_COMMIT && message == COMMIT) {
        if (status == SAE_WANTS_TOKEN)
            take_token(in, bytes);
        else if (status == (by_hash ? SAE_BY_HASH : 0)) {
            sae_work_take_commit(in, bytes);
            state = CALCULATES, came_early = false;
        } else {
            printf("WPA3: refused, status %u\n", (unsigned)status);
            state = FAILED;
        }
    } else if (state == WAIT_CONFIRM && message == CONFIRM) {
        take_confirm(in, status ? 0 : bytes);
    } else if (state == CALCULATES && message == CONFIRM && !status && bytes >= sizeof early) {
        memcpy(early, in, sizeof early);
        came_early = true;
    }
}

bool sae_join_busy(void) {
    return state == PREPARES || state == CALCULATES;
}

sae_join_t sae_join_step(void) {
    if (sae_join_busy() && !sae_work_round()) {
        if (sae_work_result == SAE_GOOD)
            go(state == PREPARES ? WAIT_COMMIT : WAIT_CONFIRM);
        else if (state == PREPARES)
            fail("nothing can be made of this password");
        else
            state = WAIT_COMMIT;  // our own or a wrong one: anybody can send that. The right one may still come
    }
    if (state == WAIT_COMMIT || state == WAIT_CONFIRM) {
        if (!due && radio_us() - sent_at > (hurry ? MOVE_US : ANSWER_US)) {
            if (hurry || tries == TRIES)
                fail("no answer");
            else
                due = true;
        }
        if (due)
            send();
    }
    return state == DONE ? SAE_JOIN_DONE : state == FAILED ? SAE_JOIN_FAILED : SAE_JOIN_ON;
}
