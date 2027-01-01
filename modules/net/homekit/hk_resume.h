// SPDX-License-Identifier: MIT
// Pair-resume, only on Bluetooth: a phone that was here before gets new keys from the last shared
// secret, without the calculations of pair-verify.
#pragma once
#include <stdint.h>

enum { HK_RESUME_ID = 8, HK_RESUMES = 8 };

typedef struct {
    uint8_t id[HK_RESUME_ID], shared[32];
    uint8_t pairing;
    uint32_t used;  // 0 = empty, else larger = later
} hk_resume_entry_t;

typedef struct {
    hk_resume_entry_t entry[HK_RESUMES];
    uint32_t count;
} hk_resume_t;

// The entry of the oldest one goes if there is no room
void hk_resume_keep(hk_resume_t *r, const uint8_t id[HK_RESUME_ID], const uint8_t shared[32],
                    uint32_t pairing);
// Takes it out: each works once. Returns its pairing, or -1
int hk_resume_take(hk_resume_t *r, const uint8_t id[HK_RESUME_ID], uint8_t shared[32]);
void hk_resume_forget(hk_resume_t *r, uint32_t pairing);
