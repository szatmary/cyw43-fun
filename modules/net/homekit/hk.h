// SPDX-License-Identifier: MIT
// HomeKit Accessory Protocol without a transport: pairing, and the values of one accessory. Runs in
// the chip, without sockets, clock or blocking. hk_ip.h puts it on TCP.
//
// The owner calls hk_work() until it returns false, whenever there is time: the long calculations
// are cut into slices of a few ms there.
//
// What the owner has to look at after calls:
//
// store_wanted  counts the changes of `store`. Copy the store, save it, set store_failed if this
//               failed, and then store_saved to the value of store_wanted from before the copy.
//               Some replies wait for that
// news          bits HK_NEWS_... that the owner clears
// written       a bit for each characteristic that a controller has changed, see hk_take_written()
#pragma once
#include "crypto_random.h"
#include "crypto_slices.h"
#include "hk_bytes.h"
#include "hk_srp.h"
#include "hk_types.h"

enum {
    // The first pairing came or the last one went: the discovery data has changed
    HK_NEWS_PAIRED = 1,
    HK_NEWS_IDENTIFY = 2,  // the accessory shall show itself, for example blink
};

#if HK_BLE
#include "hk_resume.h"
#define HK_SESSIONS 1
#elif !defined HK_SESSIONS
#define HK_SESSIONS 8  // connections at a time. HomeKit asks for 8
#endif
// After this another phone may begin to pair; the code is typed in meanwhile
enum { HK_SETUP_MS = 300000 };

enum { HK_FAILURES_MAX = 100 };  // wrong codes, then no pairing any more. HomeKit's own number

// One connection
typedef struct {
    bool secured;     // both sides have proven who they are, and everything is encrypted
    bool doomed;      // its pairing was removed: close it after the reply
    uint8_t pairing;  // place in the store, once secured
    uint8_t stage;    // of pair-verify
    uint64_t events;  // a bit for each characteristic it wants to hear of
    uint64_t news;    // and the ones it has not heard of yet
#if HK_BLE
    uint8_t shared[32];  // the secret that the keys come from
#endif

    union {
        struct {
            uint8_t shared[32], ours[32], theirs[32];
        } verify;

        struct {
            uint8_t read[32], write[32];  // from the accessory, and to it
        } keys;
    };
} hk_session_t;

typedef struct {
    hk_table_t table;
    hk_store_t store;
    volatile uint32_t store_wanted, store_saved;
    volatile bool store_failed;
    uint32_t news;
    uint64_t written;
    hk_session_t *sessions[HK_SESSIONS];
#if HK_BLE
    uint64_t changed;  // a bit for each characteristic with a new value, for its owner to clear
    hk_resume_t resume;
#endif

    crypto_random_t random;
    uint8_t secret[64], public[32];  // long-term key of the accessory
    bool spare_ready;
    uint8_t spare_secret[32], spare_public[32];  // for the next pair-verify

    // One calculation at a time
    const void *worker;  // whose it is: a session, or hk itself for the spare key. NULL = nobody's
    bool worked;         // it is finished
    crypto_slices_t slices;
    uint8_t text[32 + 36 + 32];  // that gets signed

    uint8_t setup;  // stage of pair-setup
    bool srp_started, srp_ready;
    hk_session_t *pairing;  // the one that is in pair-setup
    uint32_t setup_since, save_target;
    hk_pairing_t candidate;  // not yet checked
    hk_srp_t srp;
} hk_t;

// store: as it was saved, or zeros. random: 256 bits or more that nobody can guess, in any form.
// False = the table or the store makes no sense
bool hk_start(hk_t *hk, const hk_table_t *table, const hk_store_t *store, const void *random,
              uint32_t bytes);
bool hk_work(hk_t *hk);  // true = there is more to do

bool hk_paired(const hk_t *hk);
bool hk_session_open(hk_t *hk, hk_session_t *s);  // false = HK_SESSIONS are open
void hk_session_close(hk_t *hk, hk_session_t *s);

// ---- Pairing ------------------------------------------------------------------------------------
// Each takes a request in TLV8 and writes the reply, which needs 480 bytes

typedef enum {
    HK_DONE,
    HK_WAIT,  // call again with the same request after hk_work()
    HK_BAD,   // not a valid request
} hk_result_t;

hk_result_t hk_pair_setup(hk_t *hk, hk_session_t *s, hk_in_t in, hk_out_t *o, uint32_t now_ms);
hk_result_t hk_pair_verify(hk_t *hk, hk_session_t *s, hk_in_t in, hk_out_t *o);
// True after the reply that ends pair-verify. That one is not encrypted yet; call hk_secure() when
// it is sent
bool hk_verified(const hk_session_t *s);
void hk_secure(hk_session_t *s);
// next: 0 at first. Not 0 after HK_DONE: the list of pairings did not fit, call it again for the
// rest
hk_result_t hk_pairings(hk_t *hk, hk_session_t *s, hk_in_t in, hk_out_t *o, uint32_t *next);

// ---- Values -------------------------------------------------------------------------------------

enum {  // HomeKit's status codes
    HK_OK = 0,
    HK_E_PRIVILEGES = -70401,
    HK_E_READ_ONLY = -70404,
    HK_E_WRITE_ONLY = -70405,
    HK_E_NO_EVENTS = -70406,
    HK_E_NOT_FOUND = -70409,
    HK_E_VALUE = -70410,
};

uint32_t hk_characteristic_iid(const hk_t *hk, uint32_t i);
uint32_t hk_service_iid(const hk_t *hk, uint32_t service);
uint32_t hk_service_of(const hk_t *hk, uint32_t i);  // place of the service of a characteristic
int hk_find(const hk_t *hk, uint32_t iid);  // place in the table, or -1
int hk_subscribe(hk_t *hk, hk_session_t *s, uint32_t i, bool on);
// From a controller, which may be not secured only for "identify" without a pairing. The other
// sessions hear of it if they want to
int hk_write(hk_t *hk, hk_session_t *s, uint32_t i, hk_value_t v, bool timed);
// From the application, with its own number. False = there is none, or the value is not allowed
bool hk_set(hk_t *hk, uint32_t id, hk_value_t v);
bool hk_is_float(const hk_t *hk, uint32_t id);  // false also if there is none
// The next one a controller has changed. Only the last value of each is kept, so nothing can
// overflow
bool hk_take_written(hk_t *hk, uint32_t *id, hk_value_t *v);

// ---- Discovery ----------------------------------------------------------------------------------

enum { HK_DEVICE_ID_TEXT = 18, HK_SETUP_HASH = 4 };

void hk_device_id(const hk_t *hk, char text[HK_DEVICE_ID_TEXT]);  // "AA:BB:CC:DD:EE:FF"
bool hk_setup_hash(const hk_t *hk,
                   uint8_t hash[HK_SETUP_HASH]);  // false = the table has no setup ID
