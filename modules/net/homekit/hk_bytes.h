// SPDX-License-Identifier: MIT
// Reading from a ring or plain memory, writing to memory with a limit, and TLV8 on top of both.
#pragma once
#include <stdbool.h>
#include <stdint.h>

// Bytes from `at` to `end`, which run freely: the place is count & mask. mask ~0 = plain memory
typedef struct {
    const uint8_t *data;
    uint32_t mask, at, end;
} hk_in_t;

static inline hk_in_t hk_in(const void *data, uint32_t bytes) {
    return (hk_in_t){data, ~0u, 0, bytes};
}

static inline uint32_t hk_left(const hk_in_t *in) {
    return in->end - in->at;
}

static inline uint8_t hk_peek(const hk_in_t *in, uint32_t i) {
    return in->data[(in->at + i) & in->mask];
}

typedef struct {
    uint8_t *data;
    uint32_t size, n;
    bool full;  // something did not fit. Everything after it is left out too
} hk_out_t;

void hk_put(hk_out_t *o, const void *data, uint32_t bytes);
void hk_text(hk_out_t *o, const char *text);
void hk_number(hk_out_t *o, int32_t v);

// ---- TLV8 ---------------------------------------------------------------------------------------

enum {  // types in pairing
    TLV_METHOD = 0,
    TLV_IDENTIFIER = 1,
    TLV_SALT = 2,
    TLV_PUBLIC_KEY = 3,
    TLV_PROOF = 4,
    TLV_SEALED = 5,
    TLV_STATE = 6,
    TLV_ERROR = 7,
    TLV_SIGNATURE = 10,
    TLV_PERMISSIONS = 11,
    TLV_SESSION = 14,
    TLV_SEPARATOR = 255,
};

enum { TLV_NONE = -1, TLV_BAD = -2 };

// Copies the first value of this type, whose pieces may be split at 255 bytes. Returns its length,
// TLV_NONE, or TLV_BAD: longer than size, or the list is cut off anywhere
int hk_tlv_get(hk_in_t in, uint8_t type, void *to, uint32_t size);
int hk_tlv_byte(hk_in_t in, uint8_t type);  // a value of one byte, or TLV_NONE or TLV_BAD
void hk_tlv_put(hk_out_t *o, uint8_t type, const void *data, uint32_t bytes);
void hk_tlv_put_byte(hk_out_t *o, uint8_t type, uint8_t value);
