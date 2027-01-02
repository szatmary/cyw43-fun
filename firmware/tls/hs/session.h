// SPDX-License-Identifier: MIT
// What the last servers gave us to go on with an old connection (RFC 8446, 4.6.1). The certificate is not checked again then,
// see verdict_holds(). Each ticket is used once: nobody can see by it that two connections come from the same device.
#pragma once
#include "fault.h"
#include "schedule.h"
#include "../certificates.h"

enum { TICKET_MAX = 512 };  // longer ones are not kept

typedef struct {
    uint16_t suite;
    uint16_t bytes;           // 0 = there is none
    uint32_t add, made;       // the age that we tell the server is hidden behind add
    uint32_t until;           // Unix time, by the server
    verdict_t verdict;        // about its certificate, when that was seen
    uint8_t psk[HASH_MAX];
    uint8_t data[TICKET_MAX];
} ticket_t;

// Takes the ticket for this server away from the store. False = there is none that may be used
bool session_take(const tls_peer_t *peer, tls_decide_t decide, uint32_t now, ticket_t *to);

// After a handshake: its server may send tickets. Returns the number for session_ticket()
uint32_t session_begin(const tls_peer_t *peer, uint16_t suite, const uint8_t resumption[HASH_MAX], const verdict_t *verdict);
// The body of a NewSessionTicket for this number. Returns the alert, 0 = none. It is not kept if newer servers took the place
int session_ticket(uint32_t number, uint32_t now, const uint8_t *body, uint32_t bytes);
