// SPDX-License-Identifier: MIT
#include "sae_ap.h"
#include <stdio.h>
#include <string.h>
#include "../crypto/sha256.h"
#include "../radio/radio.h"
#include "kept.h"
#include "sae_work.h"
#include "wipe.h"
#include "wpa_parts.h"

enum { FRONT = 6, SAE = 3 };  // bytes before a commit or confirm: the algorithm, the number of the message, the status
enum { COMMIT = 1, CONFIRM = 2, WRONG_PROOF = 15 };
enum { ANSWER_US = 2000000 };  // for the confirm of a station, which has to calculate, too, and for a question once more
enum { GROUPS = 3 + 32 };      // the most that we take behind a commit: what the station had refused before

typedef struct {
    uint8_t station[6], commit[SAE_COMMIT + GROUPS];
    uint32_t bytes;  // 0 = there is none
    bool by_hash;
} try_t;

static enum { NOTHING, PREPARES, CALCULATES, WAIT_CONFIRM, DONE } state;
static try_t now, next;
static uint32_t since;
static bool due;  // our commit has to go out
static uint8_t me[6], secret[32];  // secret: for the tokens
static char name[33], password[64];

static bool send(const uint8_t to[6], uint8_t *f, uint32_t message, uint32_t status, uint32_t n) {
    f[0] = SAE, f[1] = 0, f[2] = message, f[3] = 0, f[4] = status, f[5] = 0;
    return sae_ap_send(to, f, FRONT + n);
}

bool sae_ap_busy(void) {
    return state == PREPARES || state == CALCULATES;
}

void sae_ap_begin(const uint8_t address[6], const char *n, const char *p) {
    memcpy(me, address, 6);
    strncpy(name, n, sizeof name - 1), strncpy(password, p, sizeof password - 1);
    wpa_random(secret);
}

void sae_ap_end(void) {
    sae_work_forget();
    wipe(&now, sizeof now), wipe(&next, sizeof next);
    wipe(name, sizeof name), wipe(password, sizeof password), wipe(secret, sizeof secret);
    state = NOTHING;
}

bool sae_ap_hunted(const uint8_t station[6]) {
    return state == DONE && !now.by_hash && !memcmp(now.station, station, 6);
}

// ---- receiving ---------------------------------------------------------------------------------

// Only who gets our answers can know it. So the many senders of somebody who invents them cost us no calculation while another one is at it
static void make_token(const uint8_t station[6], uint8_t token[32]) {
    sha256_mac_t m;
    sha256_mac_start(&m, secret);
    sha256_mac_add(&m, station, 6);
    sha256_mac_end(&m, token);
}

static void has_to_wait(const try_t *t, const uint8_t *token, uint32_t token_bytes) {
    uint8_t right[32], f[FRONT + 5 + sizeof right];
    make_token(t->station, right);
    if (token_bytes != sizeof right || !wpa_same(token, right, sizeof right))
        send(t->station, f, COMMIT, SAE_WANTS_TOKEN, sae_want_token(t->by_hash, right, sizeof right, f + FRONT));
    else if (!next.bytes || !memcmp(next.station, t->station, 6))
        next = *t;  // else it asks again by itself
}

static void got_commit(const uint8_t station[6], uint32_t status, const uint8_t *in, uint32_t bytes) {
    uint8_t content[SAE_COMMIT_MOST], token[SAE_TOKEN];
    uint32_t token_bytes;
    try_t t = {.by_hash = status == SAE_BY_HASH};
    bool ours = state != NOTHING && !memcmp(now.station, station, 6);
    if ((status && !t.by_hash) || bytes < 2 || bytes > sizeof content)
        return;
    if (in[0] != SAE_GROUP || in[1]) {
        uint8_t f[FRONT + 2];
        memcpy(f + FRONT, in, 2);
        send(station, f, COMMIT, SAE_OTHER_GROUP, 2);
        return;
    }
    memcpy(content, in, bytes);
    t.bytes = sae_cut_token(t.by_hash, content, bytes, token, &token_bytes);
    if (t.bytes < SAE_COMMIT || t.bytes > sizeof t.commit)
        return;
    memcpy(t.station, station, 6), memcpy(t.commit, content, t.bytes);
    if (ours && t.bytes == now.bytes && !memcmp(t.commit, now.commit, t.bytes)) {  // it did not get our answer, or we are not ready
        due = state == WAIT_CONFIRM;
        return;
    }
    if (sae_ap_busy() || (state == WAIT_CONFIRM && !ours))
        has_to_wait(&t, token, token_bytes);
    else
        next = t, state = NOTHING;
}

static void answer_confirm(void) {
    uint8_t f[FRONT + SAE_CONFIRM];
    sae_confirm(&sae, f + FRONT);
    send(now.station, f, CONFIRM, 0, SAE_CONFIRM);  // if there is no room, it asks again
}

static void got_confirm(const uint8_t station[6], uint32_t status, const uint8_t *in, uint32_t bytes) {
    if (memcmp(now.station, station, 6) || status || (state != WAIT_CONFIRM && state != DONE))
        return;
    if (sae_take_confirm(&sae, in, bytes)) {
        if (state == WAIT_CONFIRM)
            kept_add(station, sae.pmk, sae.pmkid);
        state = DONE, since = radio_us();
        answer_confirm();
    } else if (state == WAIT_CONFIRM) {
        uint8_t f[FRONT];
        printf("WPA3: a station has another password\n");
        send(station, f, CONFIRM, WRONG_PROOF, 0);
        state = NOTHING;
    }
}

void sae_ap_frame(const uint8_t from[6], const uint8_t *in, uint32_t bytes) {
    if (bytes < FRONT || in[0] != SAE || in[1] || in[3])
        return;
    uint32_t status = in[4] | in[5] << 8;
    if (in[2] == COMMIT)
        got_commit(from, status, in + FRONT, bytes - FRONT);
    else if (in[2] == CONFIRM)
        got_confirm(from, status, in + FRONT, bytes - FRONT);
}

// ---- calculating and sending -------------------------------------------------------------------

static void send_commit(void) {
    uint8_t f[FRONT + SAE_COMMIT_MOST];
    due = !send(now.station, f, COMMIT, now.by_hash ? SAE_BY_HASH : 0, sae_commit(&sae, NULL, 0, f + FRONT));
}

void sae_ap_step(void) {
    if (sae_ap_busy() && !sae_work_round()) {
        if (sae_work_result != SAE_GOOD) {
            state = NOTHING;
        } else if (state == PREPARES) {
            state = CALCULATES;
            sae_work_take_commit(now.commit, now.bytes);
        } else
            state = WAIT_CONFIRM, due = true, since = radio_us();
    }
    if (state == WAIT_CONFIRM && due)
        send_commit();
    if ((state == WAIT_CONFIRM || state == DONE) && radio_us() - since > ANSWER_US) {
        sae_work_end();
        state = NOTHING;
    }
    if ((state == NOTHING || state == DONE) && next.bytes) {
        now = next, next.bytes = 0;
        state = PREPARES;
        sae_work_begin(name, password, now.by_hash, me, now.station);
    }
}
