// SPDX-License-Identifier: MIT
// How libFuzzer changes the inputs of hs_fuzz.c and hs_serve_fuzz.c, which are lists of steps: kind (1 byte), length (2 bytes,
// little endian) and so many bytes, after one byte for all.
// Before it: the steps TAKE and LATER, which have a message, their number KINDS, and message_types[], the kinds of messages
#pragma once
#include <stdlib.h>
#include <string.h>

// Random bytes alone seldom leave a list of steps, or a message with the right length

size_t LLVMFuzzerMutate(uint8_t *data, size_t n, size_t most);

static uint32_t step_bytes(const uint8_t *at, const uint8_t *end) {  // with its head. 0 = there is none
    uint32_t n = end - at < 3 ? 0 : 3 + (at[1] | at[2] << 8);
    return n <= end - at ? n : 0;
}

static uint32_t dice(unsigned *state, uint32_t n) {  // 0 to n - 1
    *state = *state * 1103515245u + 12345;
    return (*state >> 16) % n;
}

size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t n, size_t most, unsigned chance) {
    uint8_t *at = data + 1, *end = data + n, *next;
    uint32_t steps = 0, all = 0;
    uint32_t what = dice(&chance, 12);
    for (uint32_t k; n && (k = step_bytes(at + all, end)); steps++)
        all += k;
    if (!steps || what < 2)
        return LLVMFuzzerMutate(data, n, most);
    for (uint32_t skip = dice(&chance, steps); skip--;)
        at += step_bytes(at, end);
    uint32_t size = step_bytes(at, end), rest = end - at - size;
    next = at + size;
    if (what == 2) {  // leave out up to four
        for (uint32_t more = dice(&chance, 4), k; more-- && (k = step_bytes(next, end));)
            next += k;
        memmove(at, next, end - next);
        return n - (next - at);
    }
    if (what == 3 && n + size <= most) {  // twice
        memmove(next + size, next, rest);
        memcpy(next, at, size);
        return n + size;
    }
    bool whole = (*at % KINDS == TAKE || *at % KINDS == LATER) && size >= 7;  // one message: its length stays right
    uint32_t head = whole ? 7 : 3, room = most - n + size - head;
    if (!room)  // LLVMFuzzerMutate() would give a byte all the same
        return n;
    if (whole && what == 4) {  // another kind of message
        at[3] = message_types[dice(&chance, sizeof message_types)];
        return n;
    }
    if (whole && what == 5 && size >= 9) {  // a length that reaches to the end of the message, or nearly
        uint32_t places = size > 40 && dice(&chance, 2) ? 32 : size - 8;  // most are near the beginning
        uint8_t *length = at + 7 + dice(&chance, places);
        uint32_t left = next - length - 2, less = dice(&chance, 4);
        left -= less < left ? less : left;
        length[0] = left >> 8;
        length[1] = left;
        return n;
    }
    uint8_t *part = malloc(room + 1);
    memcpy(part, at + head, size - head);
    uint32_t bytes = dice(&chance, 4);  // only the first few
    if (!whole || what != 6 || bytes > size - head)
        bytes = LLVMFuzzerMutate(part, size - head, room < 65000 ? room : 65000);
    memmove(at + head + bytes, next, rest);
    memcpy(at + head, part, bytes);
    free(part);
    if (whole) {
        at[4] = bytes >> 16;
        at[5] = bytes >> 8;
        at[6] = bytes;
    }
    at[1] = head - 3 + bytes;
    at[2] = (head - 3 + bytes) >> 8;
    return n - size + head + bytes;
}
