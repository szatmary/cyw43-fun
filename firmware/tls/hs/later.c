// SPDX-License-Identifier: MIT
#include "later.h"
#include <string.h>
#include "session.h"

const br_hash_class *suite_hash(uint16_t suite) {
    return suite == AES_256_GCM ? &br_sha384_vtable : &br_sha256_vtable;
}

uint32_t suite_key_bytes(uint16_t suite) {
    return suite == AES_128_GCM ? 16 : 32;
}

void traffic_keys(uint16_t suite, const uint8_t *secret, uint8_t key[32], uint8_t iv[12]) {
    expand_label(suite_hash(suite), false, secret, "key", NULL, 0, key, suite_key_bytes(suite));
    expand_label(suite_hash(suite), false, secret, "iv", NULL, 0, iv, 12);
}

static void update(later_t *l, bool ours) {
    const br_hash_class *hash = suite_hash(l->suite);
    uint8_t *secret = ours ? l->ours : l->theirs;
    expand_label(hash, l->datagrams, secret, "traffic upd", NULL, 0, secret, hash_bytes(hash));
    l->carrier->secret(l->to, HS_APPLICATION, ours, l->suite, secret);
}

static void key_update(later_t *l, uint32_t rest) {
    static const uint8_t answer[] = {24, 0, 0, 1, 0};  // and we do not ask for the same
    if (l->head[4] > 1)
        l->fault = (hs_fault_t){ILLEGAL_PARAMETER, HS_PROTOCOL};
    else if (rest)  // in the same record, but it should have the new keys
        l->fault = (hs_fault_t){UNEXPECTED_MESSAGE, HS_PROTOCOL};
    else {
        update(l, false);
        if (l->head[4]) {
            l->carrier->send(l->to, HS_APPLICATION, answer, sizeof answer);
            update(l, true);
        }
    }
}

bool later_inside(const later_t *l) {
    return l->have || l->left;
}

// ---- Tickets ------------------------------------------------------------------------------------

static struct {  // one for all connections, for a ticket that comes in pieces
    const later_t *owner;
    uint32_t have;
    uint8_t body[TICKET_MAX + 128];  // with its nonce, and extensions of the server's choice
} pieces;

static void ticket_take(later_t *l, uint32_t now, const uint8_t *data, uint32_t n) {
    l->left -= n;
    if (pieces.owner != l)  // it is too long, or another connection has begun one since
        return;
    memcpy(pieces.body + pieces.have, data, n);
    pieces.have += n;
    if (l->left)
        return;
    pieces.owner = NULL;
    l->fault.alert = session_ticket(l->session, now, pieces.body, pieces.have);
    l->fault.error = l->fault.alert ? HS_PROTOCOL : HS_FINE;
}

static void ticket_begin(later_t *l, uint32_t bytes) {
    l->left = bytes;
    if (bytes <= sizeof pieces.body) {
        pieces.owner = l;
        pieces.have = 0;
    } else if (pieces.owner == l)
        pieces.owner = NULL;
}

// ---- Messages -----------------------------------------------------------------------------------

void later_take(later_t *l, uint32_t now, const uint8_t *data, uint32_t n) {
    while (n && !l->fault.alert) {
        if (l->left) {
            uint32_t part = n < l->left ? n : l->left;
            ticket_take(l, now, data, part);
            data += part;
            n -= part;
            continue;
        }
        l->head[l->have++] = *data++;
        n--;
        uint32_t size = (uint32_t)l->head[1] << 16 | l->head[2] << 8 | l->head[3];
        if (l->head[0] != 4 && l->head[0] != 24)
            l->fault = (hs_fault_t){UNEXPECTED_MESSAGE, HS_PROTOCOL};
        else if (l->have == 4 && size != 1 && (l->head[0] == 24 || !size))
            l->fault = (hs_fault_t){DECODE_ERROR, HS_PROTOCOL};
        else if (l->have == 4 && l->head[0] == 4) {
            ticket_begin(l, size);
            l->have = 0;
        } else if (l->have == 5) {
            l->have = 0;
            key_update(l, n);
        }
    }
}
