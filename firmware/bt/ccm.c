// SPDX-License-Identifier: MIT
// Encryption of the packets of a connection: AES-CCM with a check of 4 bytes, as the standard has it in volume 6, part E.
// Each packet with data has a number of 39 bits that neither side ever uses twice with one key.
#include "ll.h"
#include "radio.h"

static void mix(uint8_t *to, const uint8_t *from, uint32_t bytes) {
    for (uint32_t i = 0; i < bytes; i++)
        to[i] ^= from[i];
}

void ccm_key(ccm_t *c, bool central, const uint8_t long_term[16], const uint8_t diversifier[16], const uint8_t iv[8]) {
    uint8_t key[16], from[16];
    for (uint32_t i = 0; i < 16; i++)
        key[i] = long_term[15 - i], from[i] = diversifier[15 - i];
    radio_aes(key, from, c->key);
    memcpy(c->iv, iv, 8);
    c->sent = c->heard = 0;
    c->central = central;
}

// Encrypts or decrypts the data in place and gives the check of the plain text
static void run(const ccm_t *c, uint64_t number, bool from_central, uint8_t header, uint8_t *data, uint32_t bytes, bool open,
                uint8_t check[CCM_CHECK]) {
    uint8_t sum[16], counter[16], stream[16];
    counter[0] = 1;
    for (uint32_t i = 0; i < 5; i++)
        counter[1 + i] = number >> 8 * i;
    counter[5] |= from_central << 7;
    memcpy(counter + 6, c->iv, 8);
    counter[14] = 0;
    memcpy(sum, counter, 14);
    sum[0] = 0x49;  // additional data, a check of 4 bytes, 2 bytes of length
    sum[14] = 0, sum[15] = bytes;
    radio_aes(c->key, sum, sum);
    sum[1] ^= 1;  // one byte of additional data: the header without the bits that a repetition changes
    sum[2] ^= header & 0xe3;
    radio_aes(c->key, sum, sum);
    for (uint32_t at = 0, block = 1; at < bytes; at += 16, block++) {
        uint32_t n = bytes - at < 16 ? bytes - at : 16;
        counter[15] = block;
        radio_aes(c->key, counter, stream);
        if (open)
            mix(data + at, stream, n);
        mix(sum, data + at, n);
        radio_aes(c->key, sum, sum);
        if (!open)
            mix(data + at, stream, n);
    }
    counter[15] = 0;
    radio_aes(c->key, counter, stream);
    mix(sum, stream, CCM_CHECK);
    memcpy(check, sum, CCM_CHECK);
}

bool ccm_seal(ccm_t *c, uint8_t header, uint8_t *data, uint32_t bytes) {
    if (c->sent >> 39)
        return false;
    run(c, c->sent++, c->central, header, data, bytes, false, data + bytes);
    return true;
}

bool ccm_open(ccm_t *c, uint8_t header, uint8_t *data, uint32_t bytes) {
    uint8_t check[CCM_CHECK], wrong = 0;
    if (bytes <= CCM_CHECK || c->heard >> 39)
        return false;
    bytes -= CCM_CHECK;
    run(c, c->heard++, !c->central, header, data, bytes, true, check);
    for (uint32_t i = 0; i < CCM_CHECK; i++)
        wrong |= check[i] ^ data[bytes + i];
    return !wrong;
}
