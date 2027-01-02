// SPDX-License-Identifier: MIT
// The check of the server's certificates, and of the signature that proves that it has the key. The certificates go to the
// checker of ../certificates.c, which there is once; a certificate is never stored as a whole
#pragma once
#include "fault.h"
#include "schedule.h"
#include "../certificates.h"
#include "../key.h"

void chain_begin(const char *name, tls_find_root_t find, tls_decide_t decide, uint32_t now);  // see certificates_begin()
void chain_certificate(uint32_t bytes);             // the next one, the server's comes first
void chain_bytes(const uint8_t *data, uint32_t n);  // some of it
void chain_certificate_end(void);
hs_fault_t chain_end(void);  // all are there. alert 0 = they are good
tls_key_t chain_key(void);   // of the server, after chain_end(). It stays until the next chain_begin()
const verdict_t *chain_verdict(void);

// What a CertificateVerify signs: the hash of all messages before it, and of who signs (RFC 8446, 4.4.3)
void signed_hash(bool by_server, hash_t hash, const transcript_t *t, uint8_t to[HASH_MOST]);
// Of the messages before the server's CertificateVerify, with the key of the first certificate
hs_fault_t chain_signature(uint16_t scheme, const transcript_t *t, const uint8_t *signature, uint32_t n);
