// SPDX-License-Identifier: MIT
#include "common.h"
#include "curve.h"
#include "fault.h"
#include "later.h"

const uint16_t hs_suites[HS_SUITES] = {CHACHA20_POLY1305, AES_128_GCM, AES_256_GCM};
const uint16_t hs_groups[HS_GROUPS] = {X25519, P256};

bool knows(const uint16_t *list, uint32_t n, uint32_t value) {
    while (n--)
        if (list[n] == value)
            return true;
    return false;
}

bool same_bytes(const uint8_t *a, const uint8_t *b, uint32_t n) {
    uint32_t different = 0;
    while (n--)
        different |= a[n] ^ b[n];
    return !different;
}

void put_numbers(writer_t *w, const uint16_t *list, uint32_t n) {
    put_number(w, 2 * n, 2);
    for (uint32_t i = 0; i < n; i++)
        put_number(w, list[i], 2);
}

uint8_t *extension(writer_t *w, uint32_t type) {
    put_number(w, type, 2);
    return put_begin(w, 2);
}

// Each message may have an extension only once. 0 = the list is good, else the alert
int list_fault(reader_t list) {
    bool twice = false;
    while (read_left(&list)) {
        uint32_t type = read_number(&list, 2);
        read_list(&list, 2);
        for (reader_t rest = list; read_left(&rest); read_list(&rest, 2))
            twice |= read_number(&rest, 2) == type;
    }
    return list.bad ? DECODE_ERROR : twice ? ILLEGAL_PARAMETER : 0;
}

reader_t find_extension(reader_t list, uint32_t type, bool *found) {
    *found = false;
    while (read_left(&list)) {
        uint32_t t = read_number(&list, 2);
        reader_t body = read_list(&list, 2);
        if (t == type) {
            *found = true;
            return body;
        }
    }
    return (reader_t){.bad = true};
}

// ---- Messages -----------------------------------------------------------------------------------

bool frame_take(frame_t *f, const uint8_t **data, uint32_t *n) {
    uint32_t all = f->have < 4 ? 4 : f->size, part = *n < all - f->have ? *n : all - f->have;
    bool head = f->have < 4 && f->have + part == 4;
    memcpy(f->message + f->have, *data, part);
    f->have += part;
    *data += part;
    *n -= part;
    if (head)
        f->size = 4 + ((uint32_t)f->message[1] << 16 | f->message[2] << 8 | f->message[3]);
    return head;
}

bool frame_whole(const frame_t *f) {
    return f->have >= 4 && f->have == f->size;
}

bool frame_collect(frame_t *f, const uint8_t **data, uint32_t *n, uint32_t size, reader_t *r) {
    uint32_t part = *n < size - f->have ? *n : size - f->have;
    memcpy(f->message + f->have, *data, part);
    f->have += part;
    *data += part;
    *n -= part;
    if (f->have < size)
        return false;
    f->have = 0;
    *r = (reader_t){f->message, f->message + size, false};
    return true;
}

