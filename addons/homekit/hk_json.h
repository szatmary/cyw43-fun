// SPDX-License-Identifier: MIT
// JSON as HomeKit uses it. The reader goes over the text in place and needs no memory; the writer
// puts values into a hk_out_t.
#pragma once
#include "hk_bytes.h"

// ---- Reading ------------------------------------------------------------------------------------
// Any function returns false at the first mistake, and from then on all do

enum { JSON_NULL, JSON_BOOL, JSON_NUMBER, JSON_TEXT, JSON_OBJECT, JSON_ARRAY };

typedef struct {
    uint8_t kind;
    bool negative;
    int16_t power;    // a number is digits * 10^power
    uint64_t digits;  // also 0 or 1 of JSON_BOOL
} json_value_t;

typedef struct {
    hk_in_t in;
    bool bad;
} json_in_t;

bool json_open(json_in_t *j, char bracket);  // '{' or '['
// The next member of an object or an array. False = the end, or a mistake. key gets a name, cut at
// its size (0 = array)
bool json_next(json_in_t *j, bool *first, char *key, uint32_t size);
bool json_value(json_in_t *j, json_value_t *v);  // objects and arrays are skipped. Text is not kept
bool json_end(json_in_t *j);                     // nothing but space follows

bool json_to_uint(const json_value_t *v, uint64_t *n);  // false = not a whole number, or too large
bool json_to_int(const json_value_t *v, int32_t *n);
bool json_to_float(const json_value_t *v, float *f);

// ---- Writing ------------------------------------------------------------------------------------

void json_put_text(hk_out_t *o, const char *text);  // with its quotes
void json_put_float(hk_out_t *o, float f);          // at most 7 digits, without an exponent
