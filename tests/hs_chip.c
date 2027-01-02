// SPDX-License-Identifier: MIT
// The handshake of TLS 1.3 compiled for the chip, for the emulator of hs_chip.py
#include <string.h>
#include "hs.h"
#include "server.h"

tls_peer_t chip_peer;
uint8_t chip_data[16384], chip_sent[4096], chip_root_name[32], chip_root[TLS_KEY_BYTES];
uint32_t chip_sent_bytes, chip_root_bytes, chip_random = 1;
hs_t chip_hs;
later_t chip_later;
serve_t chip_serve;
uint8_t chip_key[32], chip_chain[3072];
serve_identity_t chip_identity = {chip_chain, 0, chip_key};

__attribute__((noinline)) void side_pause(void) {
    __asm volatile("nop");
}

static void send(void *to, hs_level_t level, const uint8_t *message, uint32_t bytes) {
    memcpy(chip_sent, message, bytes);
    chip_sent_bytes = bytes;
}

static void secret(void *to, hs_level_t level, bool ours, uint16_t suite, const uint8_t *from) {
    uint8_t key[32], iv[12];
    traffic_keys(suite, from, key, iv);
}

static int numbers(uint8_t *to, unsigned n) {  // not random, only for counting
    while (n--)
        to[n] = (chip_random = chip_random * 1103515245 + 12345) >> 16;
    return 1;
}

static uint32_t find_root(const uint8_t name[32], uint32_t index, uint8_t key[TLS_KEY_BYTES]) {
    if (index || memcmp(name, chip_root_name, 32))
        return 0;
    memcpy(key, chip_root, chip_root_bytes);
    return chip_root_bytes;
}

void chip_start(uint32_t now) {
    static const hs_carrier_t carrier = {send, secret};
    hs_start(&chip_hs, &(hs_setup_t){&carrier, NULL, &chip_peer, true, 0, now, find_root, NULL, numbers});
}

void chip_take(hs_level_t level, uint32_t n) {
    hs_take(&chip_hs, &chip_later, level, chip_data, n);
}

void chip_later_take(uint32_t now, uint32_t n) {
    later_take(&chip_later, now, chip_data, n);
}

uint32_t chip_state(void) {  // alert, done
    return chip_hs.fault.alert | chip_hs.done << 8;
}

// ---- The server. All messages of one call are in chip_sent, one after the other

static void serve_send(void *to, hs_level_t level, const uint8_t *message, uint32_t bytes) {
    memcpy(chip_sent + chip_sent_bytes, message, bytes);
    chip_sent_bytes += bytes;
}

void chip_serve_start(uint32_t now) {
    static const hs_carrier_t carrier = {serve_send, secret};
    serve_start(&chip_serve, &(serve_setup_t){&carrier, NULL, &chip_identity, now, numbers});
}

void chip_serve_take(hs_level_t level, uint32_t n) {
    chip_sent_bytes = 0;
    serve_take(&chip_serve, &chip_later, level, chip_data, n);
}

uint32_t chip_serve_state(void) {  // alert, done
    return chip_serve.fault.alert | chip_serve.done << 8;
}
