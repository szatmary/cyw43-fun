// SPDX-License-Identifier: MIT
// For tls_words.c and tls_pieces.c, which test ../firmware/sockets/tls_tight.c after the handshake: what it needs for one
#pragma once
tls_shake_t work;
void work_begin(const void *owner, const tls_peer_t *peer) {}
void work_run(void (*what)(void *with), void *with) {}
bool work_round(void) { return false; }
void work_end(void) {}
void work_hs(const hs_carrier_t *carrier, void *to) {}
int work_hs_failed(void) { return 0; }
void work_engine(uint8_t *out, uint32_t out_bytes) {}
void work_engine_moved(bool sent, uint32_t bytes) {}
int work_engine_failed(void) { return 0; }
uint32_t clock_now(void) { return 0; }
void side_wait(void) {}
void hs_take(hs_t *h, later_t *later, hs_level_t level, const uint8_t *data, uint32_t n) {}
void later_take(later_t *l, uint32_t now, const uint8_t *data, uint32_t n) {}
bool later_inside(const later_t *l) { return false; }
void traffic_keys(uint16_t suite, const uint8_t *secret, uint8_t key[32], uint8_t iv[12]) {}
uint32_t suite_key_bytes(uint16_t suite) { return 0; }
void tls_client_remember(const br_ssl_client_context *c, const tls_peer_t *peer) {}
void tls_client_keys(tls_reader_t *reader, tls_writer_t *writer, const br_ssl_client_context *c) {}
unsigned br_ssl_engine_current_state(const br_ssl_engine_context *c) { return 0; }
unsigned char *br_ssl_engine_sendrec_buf(const br_ssl_engine_context *c, size_t *n) { return NULL; }
unsigned char *br_ssl_engine_recvrec_buf(const br_ssl_engine_context *c, size_t *n) { return NULL; }
