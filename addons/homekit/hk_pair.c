// SPDX-License-Identifier: MIT
// Pair-setup, pair-verify and the list of pairings, for hk.h. Requests come again after HK_WAIT, so
// each step looks at the stage first and does its long work only once.
#include "hk.h"
#include <string.h>
#include "hk_keys.h"

enum {  // errors in TLV8
    E_UNKNOWN = 1,
    E_AUTHENTICATION = 2,
    E_MAX_PEERS = 4,
    E_MAX_TRIES = 5,
    E_UNAVAILABLE = 6,
    E_BUSY = 7,
};

enum { METHOD_SETUP, METHOD_SETUP_MFI, METHOD_ADD = 3, METHOD_REMOVE, METHOD_LIST, METHOD_RESUME };

enum {  // hk->setup
    SETUP_IDLE,
    SETUP_M2_SENT,
    SETUP_SECRET,   // SRP calculates
    SETUP_CHECK,    // it is ready
    SETUP_REFUSED,  // wrong code; its count is on the way to the flash
    SETUP_M4_SENT,
    SETUP_CHECKING,  // the signature of the phone
    SETUP_SIGNING,
    SETUP_SAVING,  // the new pairing is on the way to the flash
};

enum {  // hk->change.stage
    CHANGE_NONE,
    CHANGE_SAVING,
    CHANGE_SAVED,
    CHANGE_FAILED,
};

enum {  // session->stage
    VERIFY_IDLE,
    VERIFY_SHARED,   // X25519 calculates
    VERIFY_SIGNING,  // our proof
    VERIFY_M2_SENT,
    VERIFY_CHECKING,  // the proof of the other side
    VERIFY_KEYS,
};

enum {
    ID_MAX = sizeof((hk_pairing_t *)0)->id,
    TAG = 16,
    SIGNATURE = 64,
    KEY = 32,
    ID = HK_DEVICE_ID_TEXT - 1
};

enum {
    INNER_MAX = 2 + ID_MAX + 2 + KEY + 2 + SIGNATURE + 8
};  // the longest list in TLV_SEALED, and a little more

static const char user[] = "Pair-Setup";

// ---- Helpers ------------------------------------------------------------------------------------

static void derive(uint8_t key[32], const uint8_t *secret, uint32_t bytes, const char *salt,
                   const char *info) {
    hk_derive(key, secret, bytes, salt, strlen(salt), info);
}

// Puts TLV_SEALED, which has the list `inner` in it
static void put_sealed(hk_out_t *o, const uint8_t key[32], const char *name,
                       const hk_out_t *inner) {
    uint8_t sealed[INNER_MAX + TAG];
    crypto_aead_ctx c;
    hk_aead_named(&c, key, name);
    crypto_aead_write(&c, sealed, sealed + inner->n, NULL, 0, inner->data, inner->n);
    hk_tlv_put(o, TLV_SEALED, sealed, inner->n + TAG);
    crypto_wipe(&c, sizeof c);
}

// Opens TLV_SEALED into `plain`. Returns its length, or -1
static int open_sealed(hk_in_t in, const uint8_t key[32], const char *name,
                       uint8_t plain[INNER_MAX + TAG]) {
    crypto_aead_ctx c;
    int n = hk_tlv_get(in, TLV_SEALED, plain, INNER_MAX + TAG);
    if (n < TAG)
        return -1;
    n -= TAG;
    hk_aead_named(&c, key, name);
    bool good = !crypto_aead_read(&c, plain, plain + n, NULL, 0, plain, n);
    crypto_wipe(&c, sizeof c);
    return good ? n : -1;
}

static hk_result_t reply_state(hk_out_t *o, int state) {
    o->n = 0;
    o->full = false;
    hk_tlv_put_byte(o, TLV_STATE, state);
    return HK_DONE;
}

static hk_result_t reply_error(hk_out_t *o, int state, int error) {
    reply_state(o, state);
    hk_tlv_put_byte(o, TLV_ERROR, error);
    return HK_DONE;
}

static int find_pairing(const hk_t *hk, const uint8_t *id, int bytes) {
    for (int i = 0; i < HK_PAIRINGS; i++) {
        const hk_pairing_t *p = &hk->store.pairings[i];
        if (bytes > 0 && p->id_bytes == bytes && !memcmp(p->id, id, bytes))
            return i;
    }
    return -1;
}

static void set_pairing(hk_pairing_t *p, const uint8_t *id, int bytes, const uint8_t key[32],
                        bool admin) {
    memset(p, 0, sizeof *p);
    memcpy(p->id, id, bytes);
    p->id_bytes = bytes;
    memcpy(p->key, key, 32);
    p->admin = admin;
}

static bool has_admin(const hk_pairing_t pairings[HK_PAIRINGS]) {
    for (int i = 0; i < HK_PAIRINGS; i++)
        if (pairings[i].id_bytes && pairings[i].admin)
            return true;
    return false;
}

bool hk_paired(const hk_t *hk) {
    return has_admin(hk->store.pairings);
}

// ---- Changes of the pairings --------------------------------------------------------------------
// One at a time. begin_change(), then the new ones into hk->change.pairings, then save_change()

static bool begin_change(hk_t *hk, const hk_session_t *by) {  // false = another one is not saved yet
    hk_change_t *c = &hk->change;
    if (c->stage != CHANGE_NONE)
        return false;
    memcpy(c->pairings, hk->store.pairings, sizeof c->pairings);
    c->by = by;
    return true;
}

static void save_change(hk_t *hk) {
    hk_change_t *c = &hk->change;
    if (!has_admin(c->pairings))  // without an administrator nobody could manage the others
        memset(c->pairings, 0, sizeof c->pairings);
    c->stage = CHANGE_SAVING;
    c->number = hk_store_changed(hk);
}

static void end_change(hk_t *hk, bool saved) {
    hk_change_t *c = &hk->change;
    bool was_paired = hk_paired(hk);
    c->stage = !c->by ? CHANGE_NONE : saved ? CHANGE_SAVED : CHANGE_FAILED;
    if (!saved)
        return;
    memcpy(hk->store.pairings, c->pairings, sizeof c->pairings);
    hk->store.failures = 0;
    if (hk_paired(hk) != was_paired)
        hk->news |= HK_NEWS_PAIRED;
#if HK_BLE
    for (int i = 0; i < HK_PAIRINGS; i++)
        if (!c->pairings[i].id_bytes)
            hk_resume_forget(&hk->resume, i);
#endif
    for (int i = 0; i < HK_SESSIONS; i++) {  // who has no pairing any more may not go on
        hk_session_t *s = hk->sessions[i];
        if (s && (s->secured || s->stage >= VERIFY_CHECKING) && !c->pairings[s->pairing].id_bytes)
            s->doomed = true;
    }
}

// It may have got into the flash all the same, so the store without it has to follow
static void give_up_change(hk_t *hk) {
    hk_store_changed(hk);
    end_change(hk, false);
}

// For the one who has made it: HK_DONE, and whether it was saved
static hk_result_t take_change(hk_t *hk, bool *saved) {
    if (hk->change.stage == CHANGE_SAVING)
        return HK_WAIT;
    *saved = hk->change.stage == CHANGE_SAVED;
    hk->change.stage = CHANGE_NONE;
    return HK_DONE;
}

// A session ends that may have made it
static void leave_change(hk_t *hk, const hk_session_t *s) {
    hk_change_t *c = &hk->change;
    if (c->stage == CHANGE_NONE || c->by != s)
        return;
    bool saved = c->stage == CHANGE_SAVED;
    c->by = NULL;
    if (c->stage != CHANGE_SAVING)
        c->stage = CHANGE_NONE;
    if (hk->pairing != s)
        return;
    // Pair-setup: the phone did not hear that it worked and will begin again
    if (c->stage == CHANGE_SAVING) {
        give_up_change(hk);
    } else if (saved) {
        begin_change(hk, NULL);
        memset(c->pairings, 0, sizeof c->pairings);
        save_change(hk);
    }
}

// ---- Store --------------------------------------------------------------------------------------

uint32_t hk_store_changed(hk_t *hk) {
    hk->rests = false;
    return ++hk->store_wanted;
}

bool hk_store_waits(const hk_t *hk) {
    return hk->store_wanted != hk->store_saved && !hk->rests;
}

bool hk_store_tried(const hk_t *hk, uint32_t number) {
    return (int32_t)(hk->store_tried - number) >= 0;
}

void hk_store_copy(const hk_t *hk, uint32_t at, void *to, uint32_t bytes) {
    enum { FIRST = offsetof(hk_store_t, pairings), END = FIRST + sizeof hk->change.pairings };

    const uint8_t *now = (const uint8_t *)&hk->store, *next = (const uint8_t *)hk->change.pairings;
    bool changes = hk->change.stage == CHANGE_SAVING;
    for (uint8_t *end = (uint8_t *)to + bytes, *p = to; p < end; p++, at++)
        *p = changes && at >= FIRST && at < END                  ? next[at - FIRST]
             : changes && at == offsetof(hk_store_t, failures) ? 0
                                                               : now[at];
}

void hk_store_result(hk_t *hk, uint32_t number, bool failed, uint32_t now) {
    if (!hk_store_tried(hk, number))
        hk->store_tried = number;
    if (!failed) {
        hk->store_saved = number;
    } else if (number == hk->store_wanted) {
        hk->rests = true;
        hk->rest_since = now;
    }
    if (hk->change.stage == CHANGE_SAVING && (int32_t)(number - hk->change.number) >= 0)
        end_change(hk, !failed);
}

static void watch_store(hk_t *hk, uint32_t now) {
    if (hk->rests && now - hk->rest_since >= HK_RETRY_MS)
        hk->rests = false;
    bool was_untried = hk->untried;
    hk->untried = hk->store_wanted != hk->store_tried;
    if (!was_untried)
        hk->untried_since = now;
    if (!hk->untried || now - hk->untried_since < HK_SAVE_MS)
        return;
    if (hk->change.stage == CHANGE_SAVING)
        give_up_change(hk);
    hk->store_tried = hk->store_wanted;
    hk->untried = false;
}

// ---- Sessions and work in the background --------------------------------------------------------

bool hk_session_open(hk_t *hk, hk_session_t *s) {
    memset(s, 0, sizeof *s);
    for (int i = 0; i < HK_SESSIONS; i++)
        if (!hk->sessions[i]) {
            hk->sessions[i] = s;
            return true;
        }
    return false;
}

static bool take_slices(hk_t *hk, const void *worker) {  // false = somebody else calculates
    if (hk->worker)
        return false;
    hk->worker = worker;
    hk->worked = false;
    return true;
}

static void end_slices(hk_t *hk, const void *worker) {
    if (hk->worker != worker)
        return;
    hk->worker = NULL;
    crypto_wipe(&hk->slices, sizeof hk->slices);
}

static void end_setup(hk_t *hk) {
    end_slices(hk, hk->pairing);
    hk->pairing = NULL;
    if (hk->setup == SETUP_IDLE)  // nobody has seen B yet
        return;
    hk->setup = SETUP_IDLE;
    uint8_t secret[32];  // the one of SRP is for one attempt only
    crypto_random(&hk->random, secret, sizeof secret);
    hk_srp_again(&hk->srp, secret);
    crypto_wipe(hk->srp.key, sizeof hk->srp.key);
    crypto_wipe(secret, sizeof secret);
    hk->srp_ready = false;
}

void hk_session_close(hk_t *hk, hk_session_t *s) {
    leave_change(hk, s);
    if (hk->pairing == s)
        end_setup(hk);
    end_slices(hk, s);
    for (int i = 0; i < HK_SESSIONS; i++)
        if (hk->sessions[i] == s)
            hk->sessions[i] = NULL;
    crypto_wipe(s, sizeof *s);
}

bool hk_work(hk_t *hk, uint32_t now) {
    static const uint8_t base[32] = {9};
    watch_store(hk, now);
    if (hk->worker && !hk->worked) {
        hk->worked = crypto_slices_step(&hk->slices);
        return true;
    }
    if (hk->worker == hk) {
        memcpy(hk->spare_public, hk->slices.result, sizeof hk->spare_public);
        hk->spare_ready = true;
        end_slices(hk, hk);
    }
    if (!hk->spare_ready && take_slices(hk, hk)) {
        crypto_random(&hk->random, hk->spare_secret, sizeof hk->spare_secret);
        crypto_slices_x25519(&hk->slices, hk->spare_secret, base);
        return true;
    }
    if (hk_paired(hk) || (hk->srp_ready && hk->setup != SETUP_SECRET))
        return false;
    if (!hk->srp_started) {
        uint8_t random[HK_SRP_SALT + 32];
        crypto_random(&hk->random, random, sizeof random);
        hk_srp_prepare(&hk->srp, user, hk->table.code, random, random + HK_SRP_SALT);
        crypto_wipe(random, sizeof random);
        hk->srp_started = true;
    }
    if (hk_srp_step(&hk->srp)) {
        if (hk->setup == SETUP_SECRET)
            hk->setup = SETUP_CHECK;
        hk->srp_ready = true;
    }
    return true;
}

// ---- Pair-setup ---------------------------------------------------------------------------------

static hk_result_t setup_m1(hk_t *hk, hk_session_t *s, hk_in_t in, hk_out_t *o, uint32_t now) {
    int method = hk_tlv_byte(in, TLV_METHOD);
    if (method != METHOD_SETUP &&
        method != METHOD_SETUP_MFI)  // the second one gets no proof of a certification
        return HK_BAD;
    if (hk_paired(hk))
        return reply_error(o, 2, E_UNAVAILABLE);
    if (hk->store.failures >= HK_FAILURES_MAX)
        return reply_error(o, 2, E_MAX_TRIES);
    if (hk->pairing && hk->pairing != s && now - hk->setup_since < HK_SETUP_MS)
        return reply_error(o, 2, E_BUSY);
    if (hk->setup != SETUP_IDLE)  // again from the start, or from somebody who did not finish
        end_setup(hk);
    hk->pairing = s;
    hk->setup_since = now;
    if (!hk->srp_ready)
        return HK_WAIT;
    uint8_t public[HK_SRP_BYTES];
    int bytes = hk_srp_public(&hk->srp, public);
    reply_state(o, 2);
    hk_tlv_put(o, TLV_PUBLIC_KEY, public, bytes);
    hk_tlv_put(o, TLV_SALT, hk->srp.salt, HK_SRP_SALT);
    hk->setup = SETUP_M2_SENT;
    return HK_DONE;
}

static hk_result_t setup_refuse(hk_t *hk, hk_out_t *o, int state) {
    end_setup(hk);
    return reply_error(o, state, E_AUTHENTICATION);
}

static hk_result_t setup_m3(hk_t *hk, hk_in_t in, hk_out_t *o, uint32_t now) {
    uint8_t proof[HK_SRP_HASH], answer[HK_SRP_HASH];
    if (hk->setup == SETUP_M2_SENT || hk->setup == SETUP_CHECK)
        if (hk_tlv_get(in, TLV_PROOF, proof, sizeof proof) != sizeof proof)
            return HK_BAD;
    switch (hk->setup) {
    case SETUP_M2_SENT: {
        uint8_t other[HK_SRP_BYTES];
        int n = hk_tlv_get(in, TLV_PUBLIC_KEY, other, sizeof other);
        if (n <= 0)
            return HK_BAD;
        memmove(other + sizeof other - n, other, n);  // zeros at its start may be left out
        memset(other, 0, sizeof other - n);
        hk->setup_since = now;
        if (!hk_srp_secret(&hk->srp, other))
            return setup_refuse(hk, o, 4);
        hk->setup = SETUP_SECRET;
        return HK_WAIT;
    }
    case SETUP_SECRET:
        return HK_WAIT;
    case SETUP_CHECK:
        if (hk_srp_check(&hk->srp, user, proof, answer)) {
            reply_state(o, 4);
            hk_tlv_put(o, TLV_PROOF, answer, sizeof answer);
            hk->setup = SETUP_M4_SENT;
            return HK_DONE;
        }
        hk->store.failures++;
        hk->save_target = hk_store_changed(hk);
        hk->setup = SETUP_REFUSED;
        return HK_WAIT;
    case SETUP_REFUSED:
        return hk_store_tried(hk, hk->save_target) ? setup_refuse(hk, o, 4) : HK_WAIT;
    }
    return HK_BAD;
}

static void setup_key(const hk_t *hk, uint8_t key[32], const char *salt, const char *info) {
    derive(key, hk->srp.key, sizeof hk->srp.key, salt, info);
}

// Starts to check the signature, and keeps the pairing as a candidate
static bool open_m5(hk_t *hk, hk_in_t in) {
    uint8_t key[32], plain[INNER_MAX + TAG], signature[SIGNATURE], text[32 + ID_MAX + KEY];
    hk_pairing_t *p = &hk->candidate;
    setup_key(hk, key, "Pair-Setup-Encrypt-Salt", "Pair-Setup-Encrypt-Info");
    int n = open_sealed(in, key, "PS-Msg05", plain);
    crypto_wipe(key, sizeof key);
    if (n < 0)
        return false;
    hk_in_t inner = hk_in(plain, n);
    memset(p, 0, sizeof *p);
    int id_bytes = hk_tlv_get(inner, TLV_IDENTIFIER, p->id, sizeof p->id);
    if (id_bytes <= 0 || hk_tlv_get(inner, TLV_PUBLIC_KEY, p->key, KEY) != KEY ||
        hk_tlv_get(inner, TLV_SIGNATURE, signature, SIGNATURE) != SIGNATURE)
        return false;
    p->id_bytes = id_bytes;
    p->admin = true;
    setup_key(hk, text, "Pair-Setup-Controller-Sign-Salt", "Pair-Setup-Controller-Sign-Info");
    memcpy(text + 32, p->id, id_bytes);
    memcpy(text + 32 + id_bytes, p->key, KEY);
    crypto_slices_check(&hk->slices, signature, p->key, text, 32 + id_bytes + KEY);
    return true;
}

static void sign_m6(hk_t *hk) {
    char id[HK_DEVICE_ID_TEXT];
    hk_device_id(hk, id);
    setup_key(hk, hk->text, "Pair-Setup-Accessory-Sign-Salt", "Pair-Setup-Accessory-Sign-Info");
    memcpy(hk->text + 32, id, ID);
    memcpy(hk->text + 32 + ID, hk->public, KEY);
    crypto_slices_sign(&hk->slices, hk->secret, hk->text, 32 + ID + KEY);
}

static void put_m6(hk_t *hk, hk_out_t *o) {
    uint8_t key[32], inner_bytes[INNER_MAX];
    char id[HK_DEVICE_ID_TEXT];
    hk_out_t inner = {.data = inner_bytes, .size = sizeof inner_bytes};
    hk_device_id(hk, id);
    setup_key(hk, key, "Pair-Setup-Encrypt-Salt", "Pair-Setup-Encrypt-Info");
    hk_tlv_put(&inner, TLV_IDENTIFIER, id, ID);
    hk_tlv_put(&inner, TLV_PUBLIC_KEY, hk->public, KEY);
    hk_tlv_put(&inner, TLV_SIGNATURE, hk->slices.result, SIGNATURE);
    reply_state(o, 6);
    put_sealed(o, key, "PS-Msg06", &inner);
    crypto_wipe(key, sizeof key);
}

static hk_result_t setup_m5(hk_t *hk, hk_session_t *s, hk_in_t in, hk_out_t *o) {
    bool saved;
    switch (hk->setup) {
    case SETUP_M4_SENT:
        if (!take_slices(hk, s))
            return HK_WAIT;
        if (!open_m5(hk, in))
            return setup_refuse(hk, o, 6);
        hk->setup = SETUP_CHECKING;
        return HK_WAIT;
    case SETUP_CHECKING:
        if (!hk->worked)
            return HK_WAIT;
        if (!hk->slices.good)
            return setup_refuse(hk, o, 6);
        sign_m6(hk);
        hk->worked = false;
        hk->setup = SETUP_SIGNING;
        return HK_WAIT;
    case SETUP_SIGNING:
        if (!hk->worked || !begin_change(hk, s))
            return HK_WAIT;
        memset(hk->change.pairings, 0, sizeof hk->change.pairings);
        hk->change.pairings[0] = hk->candidate;
        save_change(hk);
        hk->setup = SETUP_SAVING;
        return HK_WAIT;
    case SETUP_SAVING:
        if (take_change(hk, &saved) == HK_WAIT)
            return HK_WAIT;
        if (saved)
            put_m6(hk, o);
        else  // better no pairing than one that is gone after a restart
            reply_error(o, 6, E_UNKNOWN);
        end_setup(hk);
        return HK_DONE;
    }
    return HK_BAD;
}

hk_result_t hk_pair_setup(hk_t *hk, hk_session_t *s, hk_in_t in, hk_out_t *o, uint32_t now) {
    int state = hk_tlv_byte(in, TLV_STATE);
    if (s->secured)
        return HK_BAD;
    if (state == 1)
        return setup_m1(hk, s, in, o, now);
    if (hk->pairing != s)
        return HK_BAD;
    return state == 3 ? setup_m3(hk, in, o, now) : state == 5 ? setup_m5(hk, s, in, o) : HK_BAD;
}

// ---- Pair-verify --------------------------------------------------------------------------------

static void sign_m2(hk_t *hk, const hk_session_t *s) {
    char id[HK_DEVICE_ID_TEXT];
    hk_device_id(hk, id);
    memcpy(hk->text, s->verify.ours, KEY);
    memcpy(hk->text + KEY, id, ID);
    memcpy(hk->text + KEY + ID, s->verify.theirs, KEY);
    crypto_slices_sign(&hk->slices, hk->secret, hk->text, KEY + ID + KEY);
}

static void put_m2(hk_t *hk, const hk_session_t *s, hk_out_t *o) {
    uint8_t key[32], inner_bytes[INNER_MAX];
    char id[HK_DEVICE_ID_TEXT];
    hk_out_t inner = {.data = inner_bytes, .size = sizeof inner_bytes};
    hk_device_id(hk, id);
    hk_tlv_put(&inner, TLV_IDENTIFIER, id, ID);
    hk_tlv_put(&inner, TLV_SIGNATURE, hk->slices.result, SIGNATURE);
    derive(key, s->verify.shared, 32, "Pair-Verify-Encrypt-Salt", "Pair-Verify-Encrypt-Info");
    reply_state(o, 2);
    hk_tlv_put(o, TLV_PUBLIC_KEY, s->verify.ours, KEY);
    put_sealed(o, key, "PV-Msg02", &inner);
    crypto_wipe(key, sizeof key);
}

static hk_result_t verify_m1(hk_t *hk, hk_session_t *s, hk_in_t in, hk_out_t *o) {
    static const uint8_t zero[32];
    switch (s->stage) {
    case VERIFY_IDLE:
    case VERIFY_M2_SENT:  // again from the start
        if (hk_tlv_get(in, TLV_PUBLIC_KEY, s->verify.theirs, KEY) != KEY)
            return HK_BAD;
        if (!hk->spare_ready || !take_slices(hk, s))
            return HK_WAIT;
        memcpy(s->verify.ours, hk->spare_public, KEY);
        crypto_slices_x25519(&hk->slices, hk->spare_secret, s->verify.theirs);
        crypto_wipe(hk->spare_secret, KEY);
        hk->spare_ready = false;
        s->stage = VERIFY_SHARED;
        return HK_WAIT;
    case VERIFY_SHARED:
        if (!hk->worked)
            return HK_WAIT;
        memcpy(s->verify.shared, hk->slices.result, KEY);
        if (!crypto_verify32(s->verify.shared,
                             zero)) {  // a point of low order: anybody knows the result
            end_slices(hk, s);
            s->stage = VERIFY_IDLE;
            return HK_BAD;
        }
        sign_m2(hk, s);
        hk->worked = false;
        s->stage = VERIFY_SIGNING;
        return HK_WAIT;
    case VERIFY_SIGNING:
        if (!hk->worked)
            return HK_WAIT;
        put_m2(hk, s, o);
        end_slices(hk, s);
        s->stage = VERIFY_M2_SENT;
        return HK_DONE;
    }
    return HK_BAD;
}

// Starts to check the signature of a controller that has a pairing
static bool open_m3(hk_t *hk, hk_session_t *s, hk_in_t in) {
    uint8_t key[32], plain[INNER_MAX + TAG], id[ID_MAX], signature[SIGNATURE];
    uint8_t text[KEY + ID_MAX + KEY];
    derive(key, s->verify.shared, 32, "Pair-Verify-Encrypt-Salt", "Pair-Verify-Encrypt-Info");
    int n = open_sealed(in, key, "PV-Msg03", plain);
    crypto_wipe(key, sizeof key);
    if (n < 0)
        return false;
    hk_in_t inner = hk_in(plain, n);
    int id_bytes = hk_tlv_get(inner, TLV_IDENTIFIER, id, sizeof id);
    int i = find_pairing(hk, id, id_bytes);
    if (i < 0 || hk_tlv_get(inner, TLV_SIGNATURE, signature, SIGNATURE) != SIGNATURE)
        return false;
    memcpy(text, s->verify.theirs, KEY);
    memcpy(text + KEY, id, id_bytes);
    memcpy(text + KEY + id_bytes, s->verify.ours, KEY);
    s->pairing = i;
    crypto_slices_check(&hk->slices, signature, hk->store.pairings[i].key, text,
                        KEY + id_bytes + KEY);
    return true;
}

static void make_keys(hk_session_t *s) {
    uint8_t shared[32];
    memcpy(shared, s->verify.shared, sizeof shared);
#if HK_BLE
    memcpy(s->shared, shared, sizeof shared);
#endif
    derive(s->keys.read, shared, 32, "Control-Salt", "Control-Read-Encryption-Key");
    derive(s->keys.write, shared, 32, "Control-Salt", "Control-Write-Encryption-Key");
    crypto_wipe(shared, sizeof shared);
}

static hk_result_t verify_m3(hk_t *hk, hk_session_t *s, hk_in_t in, hk_out_t *o) {
    if (s->stage == VERIFY_M2_SENT) {
        if (!take_slices(hk, s))
            return HK_WAIT;
        if (open_m3(hk, s, in)) {
            s->stage = VERIFY_CHECKING;
            return HK_WAIT;
        }
        end_slices(hk, s);
        s->stage = VERIFY_IDLE;  // one attempt for each M1
        return reply_error(o, 4, E_AUTHENTICATION);
    }
    if (s->stage != VERIFY_CHECKING)
        return HK_BAD;
    if (!hk->worked)
        return HK_WAIT;
    bool good = hk->slices.good && !s->doomed;  // the pairing may be gone since
    end_slices(hk, s);
    s->stage = good ? VERIFY_KEYS : VERIFY_IDLE;
    if (!good)
        return reply_error(o, 4, E_AUTHENTICATION);
    make_keys(s);
#if HK_BLE
    uint8_t id[32];
    derive(id, s->shared, 32, "Pair-Verify-ResumeSessionID-Salt", "Pair-Verify-ResumeSessionID-Info");
    hk_resume_keep(&hk->resume, id, s->shared, s->pairing);
#endif
    return reply_state(o, 4);
}

#if HK_BLE
// ---- Pair-resume --------------------------------------------------------------------------------

// HK_WAIT = its secret is not known here any more, so it gets the answer of pair-verify
static hk_result_t resume(hk_t *hk, hk_session_t *s, hk_in_t in, hk_out_t *o) {
    uint8_t salt[KEY + HK_RESUME_ID], tag[TAG], key[32];
    crypto_aead_ctx c;
    if (hk_tlv_get(in, TLV_PUBLIC_KEY, salt, KEY) != KEY ||
        hk_tlv_get(in, TLV_SESSION, salt + KEY, HK_RESUME_ID) != HK_RESUME_ID ||
        hk_tlv_get(in, TLV_SEALED, tag, TAG) != TAG)
        return HK_BAD;
    int pairing = hk_resume_take(&hk->resume, salt + KEY, s->shared);
    if (pairing < 0)
        return HK_WAIT;
    hk_derive(key, s->shared, 32, salt, sizeof salt, "Pair-Resume-Request-Info");
    hk_aead_named(&c, key, "PR-Msg01");
    if (crypto_aead_read(&c, NULL, tag, NULL, 0, NULL, 0))
        return reply_error(o, 2, E_AUTHENTICATION);
    crypto_random(&hk->random, salt + KEY, HK_RESUME_ID);
    hk_derive(key, s->shared, 32, salt, sizeof salt, "Pair-Resume-Response-Info");
    hk_aead_named(&c, key, "PR-Msg02");
    crypto_aead_write(&c, NULL, tag, NULL, 0, NULL, 0);
    crypto_wipe(&c, sizeof c);
    hk_derive(key, s->shared, 32, salt, sizeof salt, "Pair-Resume-Shared-Secret-Info");
    memcpy(s->verify.shared, key, sizeof key);
    crypto_wipe(key, sizeof key);
    s->pairing = pairing;
    make_keys(s);
    hk_resume_keep(&hk->resume, salt + KEY, s->shared, pairing);
    s->stage = VERIFY_KEYS;
    reply_state(o, 2);
    hk_tlv_put_byte(o, TLV_METHOD, METHOD_RESUME);
    hk_tlv_put(o, TLV_SESSION, salt + KEY, HK_RESUME_ID);
    hk_tlv_put(o, TLV_SEALED, tag, TAG);
    return HK_DONE;
}
#endif

hk_result_t hk_pair_verify(hk_t *hk, hk_session_t *s, hk_in_t in, hk_out_t *o) {
    int state = hk_tlv_byte(in, TLV_STATE);
    if (s->secured || s->stage == VERIFY_KEYS)
        return HK_BAD;
#if HK_BLE
    if (state == 1 && hk_tlv_byte(in, TLV_METHOD) == METHOD_RESUME &&
        (s->stage == VERIFY_IDLE || s->stage == VERIFY_M2_SENT)) {
        end_slices(hk, s);
        hk_result_t r = resume(hk, s, in, o);
        if (r != HK_WAIT)
            return r;
    }
#endif
    return state == 1 ? verify_m1(hk, s, in, o) : state == 3 ? verify_m3(hk, s, in, o) : HK_BAD;
}

bool hk_verified(const hk_session_t *s) {
    return s->stage == VERIFY_KEYS;
}

void hk_secure(hk_session_t *s) {
    s->stage = VERIFY_IDLE;
    s->secured = true;
}

// ---- Pairings -----------------------------------------------------------------------------------

enum { PAIRINGS_SAVING = 1000 };  // in *next: the change is on the way to the flash

static hk_result_t add_pairing(hk_t *hk, const hk_session_t *s, hk_in_t in, hk_out_t *o) {
    uint8_t id[ID_MAX], key[KEY];
    int id_bytes = hk_tlv_get(in, TLV_IDENTIFIER, id, sizeof id);
    int permissions = hk_tlv_byte(in, TLV_PERMISSIONS);
    if (id_bytes <= 0 || hk_tlv_get(in, TLV_PUBLIC_KEY, key, KEY) != KEY || permissions < 0 ||
        permissions > 1)
        return HK_BAD;
    int i = find_pairing(hk, id, id_bytes);
    if (i >= 0 && memcmp(hk->store.pairings[i].key, key, KEY))
        return reply_error(o, 2, E_UNKNOWN);
    for (int k = 0; i < 0 && k < HK_PAIRINGS; k++)
        if (!hk->store.pairings[k].id_bytes)
            i = k;
    if (i < 0)
        return reply_error(o, 2, E_MAX_PEERS);
    begin_change(hk, s);
    set_pairing(&hk->change.pairings[i], id, id_bytes, key, permissions);
    save_change(hk);
    return HK_WAIT;
}

static hk_result_t remove_pairing(hk_t *hk, const hk_session_t *s, hk_in_t in) {
    uint8_t id[ID_MAX];
    int id_bytes = hk_tlv_get(in, TLV_IDENTIFIER, id, sizeof id);
    if (id_bytes <= 0)
        return HK_BAD;
    int i = find_pairing(hk, id, id_bytes);
    begin_change(hk, s);
    if (i >= 0)
        memset(&hk->change.pairings[i], 0, sizeof hk->change.pairings[i]);
    save_change(hk);
    return HK_WAIT;
}

static hk_result_t list_pairings(hk_t *hk, hk_out_t *o, uint32_t *next) {
    bool first = !*next;
    if (first)
        reply_state(o, 2);
    for (uint32_t i = *next; i < HK_PAIRINGS; i++) {
        const hk_pairing_t *p = &hk->store.pairings[i];
        uint32_t start = o->n;
        if (!p->id_bytes)
            continue;
        if (!first)
            hk_tlv_put(o, TLV_SEPARATOR, NULL, 0);
        first = false;
        hk_tlv_put(o, TLV_IDENTIFIER, p->id, p->id_bytes);
        hk_tlv_put(o, TLV_PUBLIC_KEY, p->key, KEY);
        hk_tlv_put_byte(o, TLV_PERMISSIONS, p->admin);
        if (o->full) {
            o->n = start;
            o->full = false;
            *next = i;
            return HK_DONE;
        }
    }
    *next = 0;
    return HK_DONE;
}

hk_result_t hk_pairings(hk_t *hk, hk_session_t *s, hk_in_t in, hk_out_t *o, uint32_t *next) {
    int method = hk_tlv_byte(in, TLV_METHOD);
    if (!s->secured || hk_tlv_byte(in, TLV_STATE) != 1 || method < METHOD_ADD ||
        method > METHOD_LIST)
        return HK_BAD;
    if (*next == PAIRINGS_SAVING) {
        bool saved;
        if (take_change(hk, &saved) == HK_WAIT)
            return HK_WAIT;
        *next = 0;
        return saved ? reply_state(o, 2) : reply_error(o, 2, E_UNKNOWN);
    }
    if (s->doomed || !hk->store.pairings[s->pairing].admin)
        return reply_error(o, 2, E_AUTHENTICATION);
    if (method == METHOD_LIST)
        return list_pairings(hk, o, next);
    if (hk->change.stage != CHANGE_NONE)
        return HK_WAIT;
    hk_result_t r = method == METHOD_ADD ? add_pairing(hk, s, in, o) : remove_pairing(hk, s, in);
    if (r == HK_WAIT)
        *next = PAIRINGS_SAVING;
    return r;
}
