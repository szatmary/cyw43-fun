// SPDX-License-Identifier: MIT
// SAE, the handshake of WPA3 (IEEE 802.11, 12.4), with group 19: both sides prove that they know the password and get a new key,
// and who listens, or tries a password, learns nothing that helps to try others later. It works for both sides, and knows no
// frames and no time: sae_join.c has those, and for our own access point sae_ap.c. In this order, sae_begin() and sae_take_commit() take long and call side_pause():
//
//   sae_begin(), sae_commit() sent, sae_take_commit(), sae_confirm() sent, sae_take_confirm(). Then pmk and pmkid are good
//
// A commit and a confirm are what an authentication frame has behind its first 6 bytes.
#pragma once
#include "sae_curve.h"

enum {
    SAE_GROUP = 19,
    SAE_COMMIT = 2 + 3 * SAE_NUMBER,
    SAE_TOKEN = 255,             // the longest that we send back
    SAE_COMMIT_MOST = SAE_COMMIT + 3 + SAE_TOKEN,
    SAE_CONFIRM = 2 + 32,
    SAE_BY_HASH = 126,           // status of a commit that uses hash-to-element, 0 = hunting-and-pecking
    SAE_WANTS_TOKEN = 76,        // status: the access point is busy, and wants its token back in our commit
    SAE_OTHER_GROUP = 77,        // status: not this group
};

typedef struct {  // secret, wipe it in the end
    uint8_t element[SAE_POINT];
    uint8_t number[SAE_NUMBER];
    uint8_t mine[3 * SAE_NUMBER], theirs[3 * SAE_NUMBER];  // scalar and element, as they are sent
    uint8_t kck[32], pmk[32], pmkid[16];
    uint16_t confirms;  // how many we have sent
    bool by_hash;
} sae_t;

typedef enum {
    SAE_GOOD,
    SAE_OURS,  // our own commit came back. To be ignored, as if it had not come
    SAE_BAD,   // not allowed: to be ignored, too
} sae_result_t;

// secret: by_hash the point of sae_hash(), else the password with its 0. false: nothing can be made of this password
bool sae_begin(sae_t *s, bool by_hash, const void *secret, const uint8_t ours[6], const uint8_t theirs[6]);
// Returns the bytes. Again and with a token as often as needed, it is always the same commit
uint32_t sae_commit(const sae_t *s, const uint8_t *token, uint32_t token_bytes, uint8_t to[SAE_COMMIT_MOST]);
sae_result_t sae_take_commit(sae_t *s, const uint8_t *in, uint32_t bytes);
void sae_confirm(sae_t *s, uint8_t to[SAE_CONFIRM]);
bool sae_take_confirm(const sae_t *s, const uint8_t *in, uint32_t bytes);
// The token in an answer with SAE_WANTS_TOKEN, NULL = it has none that we could send back
const uint8_t *sae_token(bool by_hash, const uint8_t *in, uint32_t bytes, uint32_t *token_bytes);

// For the access point: such an answer, at most 5 bytes more than the token. Returns its bytes
uint32_t sae_want_token(bool by_hash, const uint8_t *token, uint32_t token_bytes, uint8_t *to);
// Takes the token out of a commit of a station, so that the rest is good for sae_take_commit(). Returns the bytes that are left. token_bytes 0 = it has none
uint32_t sae_cut_token(bool by_hash, uint8_t *in, uint32_t bytes, uint8_t token[SAE_TOKEN], uint32_t *token_bytes);
