// SPDX-License-Identifier: MIT
// Elements of DER, as certificates are made of them: a tag, a length and the content
#pragma once
#include <stdbool.h>
#include <stdint.h>

enum { DER_HEAD = 4 };  // the longest head that we take

// The head of an element, of which `have` bytes are there. Returns its size and the length of the content, 0 = it needs more
// bytes, -1 = none that we take: a tag of more than one byte, or content of 64 KB and more
static inline int der_head(const uint8_t *head, uint32_t have, uint32_t *length) {
    if (have < 2)
        return 0;
    uint32_t more = head[1] & 0x7f;
    if ((head[0] & 0x1f) == 0x1f || (head[1] & 0x80 && (!more || more > DER_HEAD - 2)))
        return -1;
    if (!(head[1] & 0x80)) {
        *length = head[1];
        return 2;
    }
    if (have < 2 + more)
        return 0;
    *length = more == 1 ? head[2] : (uint32_t)head[2] << 8 | head[3];
    return 2 + more;
}

// An element in memory that ends before limit: its tag, *p goes to its content and *end behind it. False = it is not all there
static inline bool der_next(const uint8_t **p, const uint8_t *limit, uint32_t *tag, const uint8_t **end) {
    uint32_t length;
    int head = der_head(*p, limit - *p, &length);
    if (head <= 0 || length > (uint32_t)(limit - *p - head))
        return false;
    *tag = **p;
    *p += head;
    *end = *p + length;
    return true;
}

// The same for the one tag that must be there
static inline bool der_is(const uint8_t **p, const uint8_t *limit, uint32_t tag, const uint8_t **end) {
    uint32_t found;
    const uint8_t *at = *p;
    if (!der_next(&at, limit, &found, end) || found != tag)
        return false;
    *p = at;
    return true;
}
