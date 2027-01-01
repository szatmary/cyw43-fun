// SPDX-License-Identifier: MIT
#include <stdbool.h>
#include <string.h>
#include "dns_server.h"

enum { HEADER = 12, NAME_MAX_BYTES = 255 };
enum { FORMAT_ERROR = 1, NOT_IMPLEMENTED = 4 };
enum { TYPE_A = 1, TYPE_ANY = 255, CLASS_IN = 1, CLASS_ANY = 255 };

// Bytes of the question after the header: a name, type and class. 0 = malformed
static uint32_t question_bytes(const uint8_t *q, uint32_t bytes) {
    for (uint32_t i = 0; i < bytes && i < NAME_MAX_BYTES; i += 1 + q[i]) {
        if (q[i] > 63)
            return 0;  // a pointer has nothing to point to here
        if (!q[i])
            return bytes - i >= 5 ? i + 5 : 0;
    }
    return 0;
}

uint32_t dns_server_answer(const uint8_t *question, uint32_t bytes, uint32_t ip, uint8_t reply[DNS_REPLY_MAX]) {
    if (bytes < HEADER || question[2] & 0x80)  // an answer. To answer it could go on forever
        return 0;
    uint32_t opcode = question[2] >> 3 & 15;
    bool one = !question[4] && question[5] == 1;
    uint32_t n = opcode || !one ? 0 : question_bytes(question + HEADER, bytes - HEADER);
    memset(reply, 0, HEADER);
    memcpy(reply, question, 2);
    reply[2] = 0x84 | (question[2] & 0x79);  // answer, we know it, and as asked: opcode and recursion
    reply[3] = 0x80 | (opcode ? NOT_IMPLEMENTED : n ? 0 : FORMAT_ERROR);
    if (!n)
        return HEADER;
    reply[5] = 1;
    memcpy(reply + HEADER, question + HEADER, n);
    uint8_t *p = reply + HEADER + n;
    uint32_t type = p[-4] << 8 | p[-3], class = p[-2] << 8 | p[-1];
    if ((type != TYPE_A && type != TYPE_ANY) || (class != CLASS_IN && class != CLASS_ANY))
        return HEADER + n;
    reply[7] = 1;
    const uint8_t answer[16] = {0xc0, HEADER, 0, TYPE_A, 0, CLASS_IN, 0, 0, 0, DNS_TTL_S, 0, 4, ip >> 24, ip >> 16, ip >> 8, ip};
    memcpy(p, answer, sizeof answer);
    return HEADER + n + sizeof answer;
}
