// SPDX-License-Identifier: MIT
// The part of Protocol Buffers that messages without nesting need (protobuf.dev/programming-guides/encoding).
#pragma once
#include <stdbool.h>
#include <stdint.h>

// ---- Reading ------------------------------------------------------------------------------------

typedef struct {
    const uint8_t *at, *end;
    bool bad;  // malformed. Nothing comes after it
} pb_in_t;

typedef struct {
    uint32_t number;
    uint32_t value;  // of a number: its lowest 32 bits; the bits of a float. Of a text: the length
    const uint8_t *data;  // text, NULL for a number
} pb_field_t;

bool pb_varint(pb_in_t *in, uint32_t *value);
bool pb_next(pb_in_t *in, pb_field_t *f);  // false = the end, or bad

// ---- Writing: fields that are 0 or empty are left out, as proto3 wants it -----------------------

typedef struct {
    uint8_t *at, *end;
    bool full;  // something did not fit
} pb_out_t;

uint8_t *pb_put_varint(uint8_t *to, uint32_t value);  // at most 5 bytes. Returns the end
void pb_number(pb_out_t *o, uint32_t field, uint32_t value);
void pb_fixed(pb_out_t *o, uint32_t field, uint32_t bits);  // fixed32 and float
void pb_bytes(pb_out_t *o, uint32_t field, const void *data, uint32_t bytes);
void pb_text(pb_out_t *o, uint32_t field, const char *text);
