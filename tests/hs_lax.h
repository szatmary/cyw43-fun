// SPDX-License-Identifier: MIT
// For the fuzzers of the handshake, hs_fuzz.c and dtls_fuzz.c: the handshake with a check of the server that can be lax. No
// fuzzer can make the signature of a server, so with `lax` the check of the chain and of the signature run, but are taken
// as good. Else there is no root, so nobody may get to the end
#pragma once
#include <sanitizer/asan_interface.h>
#include <stdlib.h>
#include <string.h>

// Included, as their variables have to be as new for each input
#include "../firmware/tls/hs/later.c"
#include "../firmware/tls/hs/session.c"
#define chain_end real_chain_end
#define chain_signature real_chain_signature
#include "../firmware/tls/certificates.c"
#include "../firmware/tls/hs/chain.c"
#undef chain_end
#undef chain_signature
#include "hs.h"
#include "hs_numbers.h"

static hs_t h;
static later_t later;
static uint8_t root_name[32], root_key[TLS_KEY_BYTES];
static uint32_t root_bytes;
static bool lax, proven;  // proven: a chain and a signature were good

static void need(bool good) {
    if (!good)
        abort();
}

void side_pause(void) {}

hs_fault_t chain_end(void) {
    hs_fault_t fault = real_chain_end();
    return lax ? (hs_fault_t){0, HS_FINE} : fault;
}

hs_fault_t chain_signature(uint16_t scheme, const transcript_t *t, const uint8_t *signature, uint32_t n) {
    hs_fault_t fault = {0, HS_FINE};
    if (!lax || chain_verdict()->known)  // without a key there is nothing to check with
        fault = real_chain_signature(scheme, t, signature, n);
    if (lax)
        fault = (hs_fault_t){0, HS_FINE};
    proven |= !fault.alert;
    return fault;
}

static uint32_t find_root(const uint8_t name[32], uint32_t index, uint8_t key[TLS_KEY_BYTES]) {
    if (index || memcmp(name, root_name, sizeof root_name))
        return 0;
    memcpy(key, root_key, root_bytes);
    return root_bytes;
}

static bool decide(const uint8_t key_hash[32], hs_error_t fault) {
    return true;
}

static void take_root(const uint8_t *data, uint32_t n) {
    if (!lax || n <= 32 || n > 32 + sizeof root_key)
        return;
    memcpy(root_name, data, 32);
    root_bytes = n - 32;
    memcpy(root_key, data + 32, root_bytes);
}

static void forget_all(void) {  // before each input
    memset(sessions, 0, sizeof sessions);
    last_number = next_place = root_bytes = 0;
    memset(&pieces, 0, sizeof pieces);
}
