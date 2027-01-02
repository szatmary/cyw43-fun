// SPDX-License-Identifier: MIT
// TLS 1.2 client on BearSSL and micro-ecc for the chip: ECDHE only, and certificates are checked up to a root
// that the Pico has. Used by ../lwip/tls.c and tls_tight.c. In this order for each connection:
//
//   tls_client_setup()    all algorithms and the buffers
//   br_ssl_engine_inject_entropy()
//   tls_client_begin()    the first message, with an old session if there is one
//   tls_client_remember() after the handshake
//
// There is only one checker, so from tls_client_begin() to the end of the handshake no other connection may
// do one. The program defines tls_pause().
#pragma once
#include <stdbool.h>
#include "bearssl.h"
#include "certificates.h"

// Called between the parts of a long computation, for programs that have something else to do
void tls_pause(void);

void tls_client_setup(br_ssl_client_context *c, void *in, size_t in_bytes, void *out, size_t out_bytes);

// The last sessions, to go on with an old one: much faster. Only with the same server and roots. Certificates are not
// checked again then, see verdict_holds().
// decide: NULL = only our own check counts. now: Unix time
void tls_client_begin(br_ssl_client_context *c, const tls_peer_t *peer, tls_find_root_t find, tls_decide_t decide,
                      uint32_t now);
void tls_client_remember(const br_ssl_client_context *c, const tls_peer_t *peer);
