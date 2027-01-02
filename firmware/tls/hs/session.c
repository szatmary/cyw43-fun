// SPDX-License-Identifier: MIT
#include "session.h"
#include <string.h>
#include "later.h"
#include "monocypher.h"
#include "wire.h"

static struct {
    uint32_t number;  // of the handshake that made it. 0 = free
    tls_peer_t peer;
    uint8_t resumption[HASH_MAX];  // each ticket is made from this secret
    ticket_t ticket;               // suite and verdict are there before it comes
} sessions[TLS_SESSIONS];
static uint32_t last_number, next_place;

static int find(const tls_peer_t *peer) {
    for (int k = 0; k < TLS_SESSIONS; k++)
        if (sessions[k].number && same_peer(&sessions[k].peer, peer))
            return k;
    return -1;
}

bool session_take(const tls_peer_t *peer, tls_decide_t decide, uint32_t now, ticket_t *to) {
    int k = find(peer);
    if (k < 0 || !sessions[k].ticket.bytes)
        return false;
    *to = sessions[k].ticket;
    sessions[k].ticket.bytes = 0;  // before decide(), which can take long: meanwhile the store may change
    crypto_wipe(sessions[k].ticket.psk, HASH_MAX);
    return now >= to->made && now < to->until && verdict_holds(&to->verdict, decide, now);
}

uint32_t session_begin(const tls_peer_t *peer, uint16_t suite, const uint8_t resumption[HASH_MAX], const verdict_t *verdict) {
    int k = find(peer);
    if (k < 0)
        k = next_place++ % TLS_SESSIONS;
    if (!++last_number)
        last_number = 1;
    memset(&sessions[k], 0, sizeof sessions[k]);
    sessions[k].number = last_number;
    sessions[k].peer = *peer;
    sessions[k].ticket.suite = suite;
    sessions[k].ticket.verdict = *verdict;
    memcpy(sessions[k].resumption, resumption, HASH_MAX);
    return last_number;
}

int session_ticket(uint32_t number, uint32_t now, const uint8_t *body, uint32_t bytes) {
    reader_t r = {body, body + bytes, false};
    uint32_t seconds = read_number(&r, 4), add = read_number(&r, 4);
    reader_t nonce = read_list(&r, 1), data = read_list(&r, 2);
    read_list(&r, 2);  // extensions: only one for 0-RTT, which we do not do
    uint32_t n = read_left(&data), nonce_bytes = read_left(&nonce);
    if (!read_all(&r) || !n)
        return DECODE_ERROR;
    for (int k = 0; k < TLS_SESSIONS; k++) {
        ticket_t *t = &sessions[k].ticket;
        if (sessions[k].number != number || n > sizeof t->data || nonce_bytes > HASH_MAX)
            continue;
        const br_hash_class *hash = suite_hash(t->suite);
        t->bytes = n;
        t->add = add;
        t->made = now;
        t->until = now + (seconds < TLS_SESSION_S ? seconds : TLS_SESSION_S);
        expand_label(hash, sessions[k].peer.datagrams, sessions[k].resumption, "resumption", nonce.at, nonce_bytes, t->psk,
                     hash_bytes(hash));
        memcpy(t->data, data.at, n);
    }
    return 0;
}
