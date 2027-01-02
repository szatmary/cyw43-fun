// SPDX-License-Identifier: MIT
// The check of the server's certificates, and of the signature that proves that it has the key. All that the handshake
// knows of BearSSL's X.509 is behind these calls: today they go to the checker of ../tls_client.c, which there is once
#pragma once
#include "fault.h"
#include "schedule.h"
#include "../tls_client.h"

void chain_begin(const char *name, tls_find_root_t find, uint32_t now);  // now: Unix time
void chain_certificate(uint32_t bytes);                                  // the next one, the server's comes first
void chain_bytes(const uint8_t *data, uint32_t n);                       // some of it
void chain_certificate_end(void);
hs_fault_t chain_end(void);   // all are there. alert 0 = they are good
uint32_t chain_until(void);  // Unix time: when the first of them ends, at most TLS_SESSION_S from now

// Of the messages before CertificateVerify, with the key of the first certificate
hs_fault_t chain_signature(uint16_t scheme, const transcript_t *t, const uint8_t *signature, uint32_t n);
