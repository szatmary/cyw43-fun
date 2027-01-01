// SPDX-License-Identifier: MIT
#include "hk_bytes.h"
#include <string.h>

void hk_put(hk_out_t *o, const void *data, uint32_t bytes) {
    if (o->full || bytes > o->size - o->n) {
        o->full = true;
        return;
    }
    if (bytes)  // without any, data may be NULL
        memcpy(o->data + o->n, data, bytes);
    o->n += bytes;
}

void hk_text(hk_out_t *o, const char *text) {
    hk_put(o, text, strlen(text));
}

void hk_number(hk_out_t *o, int32_t v) {
    char digits[11];
    int at = sizeof digits;
    uint32_t n = v < 0 ? -(uint32_t)v : (uint32_t)v;
    do {
        digits[--at] = '0' + n % 10;
        n /= 10;
    } while (n);
    if (v < 0)
        digits[--at] = '-';
    hk_put(o, digits + at, sizeof digits - at);
}

int hk_tlv_get(hk_in_t in, uint8_t type, void *to, uint32_t size) {
    uint32_t n = 0;
    bool found = false, goes_on = false, over = false;
    while (hk_left(&in)) {
        if (hk_left(&in) < 2)
            return TLV_BAD;
        uint8_t t = hk_peek(&in, 0);
        uint32_t bytes = hk_peek(&in, 1);
        in.at += 2;
        if (bytes > hk_left(&in))
            return TLV_BAD;
        if (found && !(goes_on && t == type))
            over = true;  // the value is complete, the rest is only checked
        if (!over && t == type) {
            if (bytes > size - n)
                return TLV_BAD;
            for (uint32_t i = 0; i < bytes; i++)
                ((uint8_t *)to)[n + i] = hk_peek(&in, i);
            n += bytes;
            found = true;
            goes_on = bytes == 255;
        }
        in.at += bytes;
    }
    return found ? (int)n : TLV_NONE;
}

int hk_tlv_byte(hk_in_t in, uint8_t type) {
    uint8_t value;
    int n = hk_tlv_get(in, type, &value, 1);
    return n == 1 ? value : n < 0 ? n : TLV_BAD;
}

void hk_tlv_put(hk_out_t *o, uint8_t type, const void *data, uint32_t bytes) {
    const uint8_t *from = data;
    do {
        uint8_t head[2] = {type, bytes < 255 ? bytes : 255};
        hk_put(o, head, 2);
        hk_put(o, from, head[1]);
        from += head[1];
        bytes -= head[1];
    } while (bytes);
}

void hk_tlv_put_byte(hk_out_t *o, uint8_t type, uint8_t value) {
    hk_tlv_put(o, type, &value, 1);
}
