// SPDX-License-Identifier: MIT
// What the last servers gave us to go on with an old connection (RFC 8446, 4.6.1). The certificate is not checked again then,
// so this ends TLS_SESSION_S after that check, and when the first certificate of the chain ends. Each ticket is used once:
// nobody can see by it that two connections come from the same device.
#pragma once
#include "fault.h"
#include "schedule.h"
#include "../tls_client.h"

enum { TICKET_MAX = 512 };  // longer ones are not kept

typedef struct {
    uint16_t suite;
    uint16_t bytes;           // 0 = there is none
    uint32_t add, made;       // the age that we tell the server is hidden behind add
    uint32_t until, checked;  // Unix time: the session ends, and only until then the certificates were checked
    uint8_t psk[HASH_MAX];
    uint8_t data[TICKET_MAX];
} ticket_t;

// Takes the ticket for this server away from the store. False = there is none
bool session_take(const tls_peer_t *peer, uint32_t now, ticket_t *to);

// After a handshake: its server may send tickets. checked: as in ticket_t. Returns the number for session_ticket()
uint32_t session_begin(const tls_peer_t *peer, uint16_t suite, const uint8_t resumption[HASH_MAX], uint32_t checked);
// The body of a NewSessionTicket for this number. Returns the alert, 0 = none. It is not kept if newer servers took the place
int session_ticket(uint32_t number, uint32_t now, const uint8_t *body, uint32_t bytes);
