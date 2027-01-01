// SPDX-License-Identifier: MIT
// Numbers and lists of a message. A read over the end sets `bad`, gives zeros, and everything after it is bad too. So a
// parser may read all it wants, and has to ask once before it believes any of it.
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

typedef struct {
    const uint8_t *at, *end;
    bool bad;
} reader_t;

static inline const uint8_t *read_bytes(reader_t *r, uint32_t n) {  // NULL = there are not so many
    const uint8_t *from = r->at;
    r->bad |= n > (uint32_t)(r->end - r->at);
    if (r->bad)
        return NULL;
    r->at += n;
    return from;
}

static inline uint32_t read_number(reader_t *r, int bytes) {
    const uint8_t *p = read_bytes(r, bytes);
    uint32_t v = 0;
    while (p && bytes--)
        v = v << 8 | *p++;
    return v;
}

static inline reader_t read_list(reader_t *r, int bytes) {  // its length comes first, in so many bytes
    uint32_t n = read_number(r, bytes);
    const uint8_t *p = read_bytes(r, n);
    return p ? (reader_t){p, p + n, false} : (reader_t){.bad = true};
}

static inline uint32_t read_left(const reader_t *r) {
    return r->bad ? 0 : r->end - r->at;
}

static inline bool read_all(const reader_t *r) {  // nothing was missing, and nothing is left
    return !r->bad && r->at == r->end;
}

typedef struct {
    uint8_t *at, *end;
    bool full;
} writer_t;

static inline uint8_t *put_space(writer_t *w, uint32_t n) {  // NULL = there is not so much
    uint8_t *to = w->at;
    w->full |= n > (uint32_t)(w->end - w->at);
    if (w->full)
        return NULL;
    w->at += n;
    return to;
}

static inline void put_bytes(writer_t *w, const void *from, uint32_t n) {
    uint8_t *to = put_space(w, n);
    if (to)
        memcpy(to, from, n);
}

static inline void put_number(writer_t *w, uint32_t v, int bytes) {
    uint8_t *to = put_space(w, bytes);
    for (; to && bytes--; v >>= 8)
        to[bytes] = v;
}

// A list whose length is not known yet: what put_begin() gives goes to put_end()
static inline uint8_t *put_begin(writer_t *w, int bytes) {
    return put_space(w, bytes);
}

static inline void put_end(writer_t *w, uint8_t *begin, int bytes) {
    if (w->full)
        return;
    writer_t length = {begin, begin + bytes, false};
    put_number(&length, w->at - begin - bytes, bytes);
}
