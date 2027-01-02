// SPDX-License-Identifier: MIT
#include "session.h"
#include <string.h>
#include "later.h"
#include "monocypher.h"
#include "wire.h"

static struct {
    uint32_t number;  // of the handshake that made it. 0 = free
    tls_peer_t peer;
    uint16_t suite;
    uint32_t checked;
    uint8_t resumption[HASH_MAX];  // each ticket is made from this secret
    ticket_t ticket;
} sessions[TLS_SESSIONS];
static uint32_t last_number, next_place;

static int find(const tls_peer_t *peer) {
    for (int k = 0; k < TLS_SESSIONS; k++) {
        const tls_peer_t *p = &sessions[k].peer;
        if (sessions[k].number && p->port == peer->port && p->trust == peer->trust && !strcmp(p->name, peer->name))
            return k;
    }
    return -1;
}

bool session_take(const tls_peer_t *peer, uint32_t now, ticket_t *to) {
    int k = find(peer);
    if (k < 0 || !sessions[k].ticket.bytes)
        return false;
    *to = sessions[k].ticket;
    crypto_wipe(&sessions[k].ticket, sizeof sessions[k].ticket);
    return now >= to->made && now < to->until;
}

uint32_t session_begin(const tls_peer_t *peer, uint16_t suite, const uint8_t resumption[HASH_MAX], uint32_t checked) {
    int k = find(peer);
    if (k < 0)
        k = next_place++ % TLS_SESSIONS;
    if (!++last_number)
        last_number = 1;
    memset(&sessions[k], 0, sizeof sessions[k]);
    sessions[k].number = last_number;
    sessions[k].peer = *peer;
    sessions[k].suite = suite;
    sessions[k].checked = checked;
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
        if (sessions[k].number != number || n > sizeof t->data || nonce_bytes > HASH_MAX || now >= sessions[k].checked)
            continue;
        const br_hash_class *hash = suite_hash(sessions[k].suite);
        uint32_t left = sessions[k].checked - now;
        t->suite = sessions[k].suite;
        t->bytes = n;
        t->add = add;
        t->made = now;
        t->until = now + (seconds < left ? seconds : left);
        t->checked = sessions[k].checked;
        expand_label(hash, sessions[k].resumption, "resumption", nonce.at, nonce_bytes, t->psk, hash_bytes(hash));
        memcpy(t->data, data.at, n);
    }
    return 0;
}
