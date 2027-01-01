// SPDX-License-Identifier: MIT
#include "hk_resume.h"
#include <string.h>
#include "monocypher.h"

void hk_resume_keep(hk_resume_t *r, const uint8_t id[HK_RESUME_ID], const uint8_t shared[32],
                    uint32_t pairing) {
    hk_resume_entry_t *e = r->entry;
    for (int i = 1; i < HK_RESUMES; i++)
        if (r->entry[i].used < e->used)
            e = &r->entry[i];
    memcpy(e->id, id, sizeof e->id);
    memcpy(e->shared, shared, sizeof e->shared);
    e->pairing = pairing;
    e->used = ++r->count;
}

int hk_resume_take(hk_resume_t *r, const uint8_t id[HK_RESUME_ID], uint8_t shared[32]) {
    for (int i = 0; i < HK_RESUMES; i++) {
        hk_resume_entry_t *e = &r->entry[i];
        if (!e->used || memcmp(e->id, id, sizeof e->id))
            continue;
        int pairing = e->pairing;
        memcpy(shared, e->shared, sizeof e->shared);
        crypto_wipe(e, sizeof *e);
        return pairing;
    }
    return -1;
}

void hk_resume_forget(hk_resume_t *r, uint32_t pairing) {
    for (int i = 0; i < HK_RESUMES; i++)
        if (r->entry[i].used && r->entry[i].pairing == pairing)
            crypto_wipe(&r->entry[i], sizeof r->entry[i]);
}
