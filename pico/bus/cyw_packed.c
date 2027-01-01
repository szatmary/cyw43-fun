// SPDX-License-Identifier: MIT
// Packed programs, option CYW_FIRMWARE_COMPRESSED. The chip unpacks them itself, see firmware/base/unpack.h.
#include "pico/stdlib.h"
#include "private.h"
#include "../../firmware/base/unpack.h"

uint32_t cyw_put_unpacker(const cyw_program_t *p, uint32_t out, uint32_t top, uint32_t then) {
    const cyw_unpacker_t *u = p->unpacker;
    unpack_job_t job = {
        .result = UNPACK_RUNS,
        .then = then,
        .work = (top - UNPACK_WORK) & ~3u,
        .packed_bytes = p->packed_len,
        .out = out,
        .bytes = p->len + p->move_count * 2,
        .moves = p->move_count,
        .crc = p->crc,
    };
    uint32_t at = ((job.work - p->packed_len) & ~3u) - sizeof job;
    cyw_write(at - u->bytes, u->code, u->bytes);
    cyw_write(at, &job, sizeof job);
    return at;
}
