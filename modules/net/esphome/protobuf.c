// SPDX-License-Identifier: MIT
#include "protobuf.h"
#include <string.h>

enum { VARINT = 0, FIXED64 = 1, BYTES = 2, FIXED32 = 5 };  // wire types

bool pb_varint(pb_in_t *in, uint32_t *value) {
    uint32_t v = 0;
    for (int shift = 0; shift < 70 && in->at < in->end; shift += 7) {  // 64 bits have up to 10 bytes
        uint8_t b = *in->at++;
        if (shift < 32)
            v |= (uint32_t)(b & 127) << shift;
        if (b < 128) {
            *value = v;
            return true;
        }
    }
    in->bad = true;
    return false;
}

static bool skip(pb_in_t *in, pb_field_t *f, uint32_t bytes) {
    if (bytes > (uint32_t)(in->end - in->at)) {
        in->bad = true;
        return false;
    }
    f->data = in->at;
    in->at += bytes;
    return true;
}

bool pb_next(pb_in_t *in, pb_field_t *f) {
    uint32_t tag;
    if (in->bad || in->at == in->end || !pb_varint(in, &tag))
        return false;
    f->number = tag >> 3;
    f->data = NULL;
    switch (tag & 7) {
    case VARINT:
        return pb_varint(in, &f->value);
    case BYTES:
        return pb_varint(in, &f->value) && skip(in, f, f->value);
    case FIXED32:
    case FIXED64:
        if (!skip(in, f, (tag & 7) == FIXED32 ? 4 : 8))
            return false;
        memcpy(&f->value, f->data, 4);
        f->data = NULL;
        return true;
    default:
        in->bad = true;
        return false;
    }
}

uint8_t *pb_put_varint(uint8_t *to, uint32_t value) {
    for (; value > 127; value >>= 7)
        *to++ = value | 128;
    *to++ = value;
    return to;
}

static bool head(pb_out_t *o, uint32_t field, uint32_t wire, uint32_t bytes) {
    o->full |= bytes + 10 > (uint32_t)(o->end - o->at);  // tag and length have up to 5 bytes each
    if (!o->full)
        o->at = pb_put_varint(o->at, field << 3 | wire);
    return !o->full;
}

void pb_number(pb_out_t *o, uint32_t field, uint32_t value) {
    if (value && head(o, field, VARINT, 0))
        o->at = pb_put_varint(o->at, value);
}

void pb_fixed(pb_out_t *o, uint32_t field, uint32_t bits) {
    if (bits && head(o, field, FIXED32, sizeof bits)) {
        memcpy(o->at, &bits, sizeof bits);
        o->at += sizeof bits;
    }
}

void pb_bytes(pb_out_t *o, uint32_t field, const void *data, uint32_t bytes) {
    if (bytes && head(o, field, BYTES, bytes)) {
        o->at = pb_put_varint(o->at, bytes);
        memcpy(o->at, data, bytes);
        o->at += bytes;
    }
}

void pb_text(pb_out_t *o, uint32_t field, const char *text) {
    pb_bytes(o, field, text, strlen(text));
}
