// SPDX-License-Identifier: MIT
// Unpacks LZMA, undoes the filter for code of tools/pack.py and checks the CRC. No constants in memory and no absolute
// addresses, so that it runs anywhere. The format: LZMA specification of Igor Pavlov, public domain, with two changes that
// tools/thumb_lzma.py makes: the contexts are the kind of a byte in Thumb code and not its address, and no end mark.
// pico/bus/cyw_unpack.c includes this file and defines UNPACK_ON_HOST: the output is a ring there and goes on in parts.
#include <stdbool.h>
#include <stddef.h>
#include "unpack.h"

enum { STATES = 12, LITERAL = 0x300 };
enum { LEN_LOW = 8, LEN_MID = 8, LEN_HIGH = 256, MIN_MATCH = 2 };
enum { SLOTS = 64, FIRST_MODEL_SLOT = 4, END_MODEL_SLOT = 14, FULL_DISTANCES = 1 << (END_MODEL_SLOT / 2), ALIGN = 4 };

typedef uint16_t prob_t;

typedef struct {
    prob_t choice[2], low[UNPACK_KINDS][LEN_LOW], mid[UNPACK_KINDS][LEN_MID], high[LEN_HIGH];
} lengths_t;

typedef struct {
    prob_t match[STATES][UNPACK_KINDS], rep[STATES], rep0[STATES], rep1[STATES], rep2[STATES];
    prob_t rep0_long[STATES][UNPACK_KINDS];
    prob_t slot[4][SLOTS], special[FULL_DISTANCES], align[1 << ALIGN];
    lengths_t match_len, rep_len;
    prob_t literal[UNPACK_KINDS][LITERAL];
} probs_t;
_Static_assert(sizeof(probs_t) <= UNPACK_WORK && 256 * 4 <= UNPACK_WORK, "UNPACK_WORK is too small");

// The state of the range decoder, used for every bit. In the chip it stays in registers, which makes it much faster
#if defined __arm__ && !defined UNPACK_ON_HOST
#define STATE(type, name, where) register type name __asm(where)
#else
#define STATE(type, name, where) static type name
#endif
STATE(uint32_t, range, "r8");
STATE(uint32_t, code, "r9");
STATE(const uint8_t *, in, "r10");  // goes on after `end`; zeros follow there
STATE(const uint8_t *, end, "r11");

#ifdef UNPACK_ON_HOST
static void more_in(void);          // called when `in` is at `end`
static void came_out(uint32_t at);  // everything before `at` is in the ring
#define OUT(i) ((i) & (UNPACK_WINDOW - 1))
enum { REACH = UNPACK_WINDOW };
#else
#define more_in()    ((void)0)
#define came_out(at) ((void)0)
#define OUT(i)       (i)
#define REACH        (~0u)
#endif

static inline void refill(void) {
    if (range >> 24)
        return;
    range <<= 8;
    code <<= 8;
    if (in == end)
        more_in();
    if (in < end)
        code |= *in;
    in++;
}

static __attribute__((noinline)) uint32_t bit(prob_t *p) {
    refill();
    uint32_t v = *p, bound = (range >> 11) * v;
    if (code < bound) {
        range = bound;
        *p = v + ((2048 - v) >> 5);
        return 0;
    }
    range -= bound;
    code -= bound;
    *p = v - (v >> 5);
    return 1;
}

static __attribute__((noinline)) uint32_t tree(prob_t *p, uint32_t bits) {
    uint32_t m = 1;
    for (uint32_t i = 0; i < bits; i++)
        m = m << 1 | bit(&p[m]);
    return m - (1u << bits);
}

static __attribute__((noinline)) uint32_t reverse_tree(prob_t *p, uint32_t bits) {
    uint32_t m = 1, v = 0;
    for (uint32_t i = 0; i < bits; i++) {
        uint32_t b = bit(&p[m]);
        m = m << 1 | b;
        v |= b << i;
    }
    return v;
}

static __attribute__((noinline)) uint32_t length(lengths_t *l, uint32_t kind) {
    if (!bit(&l->choice[0]))
        return MIN_MATCH + tree(l->low[kind], 3);
    if (!bit(&l->choice[1]))
        return MIN_MATCH + LEN_LOW + tree(l->mid[kind], 3);
    return MIN_MATCH + LEN_LOW + LEN_MID + tree(l->high, 8);
}

static uint32_t distance(probs_t *p, uint32_t len) {
    uint32_t slot = tree(p->slot[len - MIN_MATCH < 4 ? len - MIN_MATCH : 3], 6);
    if (slot < FIRST_MODEL_SLOT)
        return slot;
    uint32_t bits = (slot >> 1) - 1, d = (2 | (slot & 1)) << bits;
    if (slot < END_MODEL_SLOT)
        return d + reverse_tree(p->special + d - slot, bits);
    uint32_t direct = 0;
    for (uint32_t i = ALIGN; i < bits; i++) {
        refill();
        range >>= 1;
        uint32_t one = code >= range;
        code -= one ? range : 0;
        direct = direct << 1 | one;
    }
    return d + (direct << ALIGN) + reverse_tree(p->align, ALIGN);
}

// `matched`: the byte at the last distance, a hint after a match
static __attribute__((noinline)) uint32_t literal(prob_t *p, uint32_t matched, bool after_match) {
    uint32_t s = 1;
    while (after_match && s < 0x100) {
        uint32_t hint = (matched <<= 1) >> 8 & 1, b = bit(&p[(0x100 << hint) + s]);
        s = s << 1 | b;
        after_match = b == hint;
    }
    while (s < 0x100)
        s = s << 1 | bit(&p[s]);
    return s;
}

// The kind of the byte after `byte`. A halfword from 0xe800 on begins an instruction of 32 bits; data is taken for code
static inline uint32_t kind_after(uint32_t kind, uint32_t byte) {
    return kind & 1 ? (kind == 1 && byte >= 0xe8) << 1 : kind | 1;
}

// True if exactly `bytes` came out of the packed ones. Never reads or writes outside of the two. `packed`: what lies at
// `from`, at least the first 5 bytes
static bool unpack_lzma(const uint8_t *from, uint32_t packed, uint8_t *out, uint32_t bytes, probs_t *p) {
    for (uint32_t i = 0; i < sizeof *p / sizeof(prob_t); i++)
        ((prob_t *)p)[i] = 1024;
    if (packed < 5 || from[0] > UNPACK_CONDITIONAL)
        return false;
    range = ~0u;
    code = (uint32_t)from[1] << 24 | from[2] << 16 | from[3] << 8 | from[4];
    in = from + 5;
    end = from + packed;
    uint32_t state = 0, kind = 0, d0 = 0, d1 = 0, d2 = 0, d3 = 0;  // distances - 1
    for (uint32_t at = 0; at < bytes;) {
        came_out(at);
        if (in > end)
            return false;
        if (!bit(&p->match[state][kind])) {
            bool after_match = state >= 7;
            uint32_t byte = literal(p->literal[kind], after_match ? out[OUT(at - d0 - 1)] : 0, after_match) & 0xff;
            out[OUT(at)] = byte;
            kind = kind_after(kind, byte);
            at++;
            state = state < 4 ? 0 : state < 10 ? state - 3 : state - 6;
            continue;
        }
        uint32_t len;
        if (!bit(&p->rep[state])) {
            d3 = d2;
            d2 = d1;
            d1 = d0;
            len = length(&p->match_len, kind);
            d0 = distance(p, len);
            state = state < 7 ? 7 : 10;
        } else {
            bool one = false;
            if (!bit(&p->rep0[state])) {
                one = !bit(&p->rep0_long[state][kind]);
            } else {
                uint32_t d = d1;
                if (bit(&p->rep1[state])) {
                    d = d2;
                    if (bit(&p->rep2[state])) {
                        d = d3;
                        d3 = d2;
                    }
                    d2 = d1;
                }
                d1 = d0;
                d0 = d;
            }
            len = one ? 1 : length(&p->rep_len, kind);
            state = one ? (state < 7 ? 9 : 11) : state < 7 ? 8 : 11;
        }
        if (d0 >= at || d0 >= REACH || len > bytes - at)
            return false;
        for (uint32_t to = at + len; at < to; at++) {
            uint32_t byte = out[OUT(at - d0 - 1)];
            out[OUT(at)] = byte;
            kind = kind_after(kind, byte);
        }
    }
    return in <= end;
}

// Undoes filter_code() of tools/pack.py, which makes code easier to pack: targets of calls and long branches (BL, B.W) are
// absolute there, those of long conditional branches too with UNPACK_CONDITIONAL, and a load from the literal pool
// (LDR Rt, [pc, #n]) has the distance from the next unused literal. Words that are known to be literals are left alone.
typedef struct {
    uint32_t at, next;     // the halfword to go on with; number of the word after the last literal
    uint32_t flags;        // the first packed byte
    uint32_t literal[16];  // one bit for each of the next 512 words of the image; a load reaches 256
} code_t;

static void restore_start(code_t *c, uint32_t flags) {
    c->flags = flags;
    c->at = c->next = 0;
    for (uint32_t i = 0; i < 16; i++)
        c->literal[i] = 0;
}

// Up to halfword `end` of `all`; `h`: from halfword `first` on. An instruction may end one halfword after `end`
static inline void restore_code(code_t *c, uint16_t *h, uint32_t first, uint32_t end, uint32_t all) {
    uint32_t i = c->at, next = c->next, *literal = c->literal;
    h -= first;
    while (i < end) {
        uint32_t a = h[i], *l = &literal[i / 2 / 32 % 16], m = 1u << (i / 2 % 32);
        if (*l & m) {
            *l &= ~m;
            i = (i | 1) + 1;
        } else if (a >> 11 == 9) {
            uint32_t pc = (i + 2) / 2, known = next - pc < 256, to = pc + ((a + (known ? next - pc : 0)) & 0xff);
            h[i++] = (a & 0xff00) | (to - pc);
            literal[to / 32 % 16] |= 1u << (to % 32);
            if (!known || to >= next)
                next = to + 1;
        } else if (a >> 11 < 29) {
            i++;
        } else {  // 32 bits long
            uint32_t b = i + 1 < all ? h[i + 1] : 0;
            if ((a & 0xf800) == 0xf000 && (b & 0x9000) == 0x9000) {  // BL, B.W
                uint32_t to = (a >> 10 & 1) << 23 | (b >> 13 & 1) << 22 | (b >> 11 & 1) << 21 | (a & 0x3ff) << 11 | (b & 0x7ff);
                uint32_t d = to - (i + 2), s = d >> 23 & 1;
                h[i] = 0xf000 | s << 10 | (d >> 11 & 0x3ff);
                h[i + 1] = (b & 0xd000) | (~(d >> 22 ^ s) & 1) << 13 | (~(d >> 21 ^ s) & 1) << 11 | (d & 0x7ff);
            } else if ((a & 0xf800) == 0xf000 && (b & 0xd000) == 0x8000 && (a & 0x380) != 0x380 && c->flags) {  // Bcc.W
                uint32_t to = (a >> 10 & 1) << 19 | (b >> 11 & 1) << 18 | (b >> 13 & 1) << 17 | (a & 0x3f) << 11 | (b & 0x7ff);
                uint32_t d = to - (i + 2);
                h[i] = (a & 0xfbc0) | (d >> 19 & 1) << 10 | (d >> 11 & 0x3f);
                h[i + 1] = (b & 0xd000) | (d >> 17 & 1) << 13 | (d >> 18 & 1) << 11 | (d & 0x7ff);
            }
            i += 2;
        }
    }
    c->at = i;
    c->next = next;
}

#ifndef UNPACK_ON_HOST
static uint32_t crc32(const uint8_t *p, uint32_t bytes, uint32_t *table) {
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t v = i;
        for (int k = 0; k < 8; k++)
            v = v >> 1 ^ (0xedb88320 & -(v & 1));
        table[i] = v;
    }
    uint32_t v = ~0u;
    for (uint32_t i = 0; i < bytes; i++)
        v = v >> 8 ^ table[(v ^ p[i]) & 0xff];
    return ~v;
}

// Adds `base` to the words of `out` that `list` names: each of its bytes says how many words after the last one, 255 =
// go on by 255 words only. As moved[] in cyw/program.h
static void move_words(uint32_t *out, const uint8_t *list, uint32_t bytes, uint32_t base) {
    for (uint32_t i = 0, at = 0; i < bytes; i++) {
        at += list[i];
        if (list[i] != 255)
            out[at] += base;
    }
}

// `out` and `work`: multiples of 4
static uint32_t unpack(const uint8_t *from, uint32_t packed, uint8_t *out, uint32_t bytes, uint32_t crc, void *work) {
    if (!unpack_lzma(from, packed, out, bytes, work))
        return UNPACK_BAD_DATA;
    restore_start(work, from[0]);
    restore_code(work, (uint16_t *)out, 0, bytes / 2, bytes / 2);
    return crc32(out, bytes, work) == crc ? UNPACK_OK : UNPACK_BAD_CRC;
}
#endif

#if defined __arm__ && !defined UNPACK_ON_HOST
#include "../../include/cyw/regs.h"
#define REG(a) (*(volatile uint32_t *)(a))

__attribute__((used, noinline)) static uint32_t run(unpack_job_t *job) {
    uint32_t *out = (uint32_t *)job->out, resources = REG(PMU_MAX_RES);
    if (job->then == UNPACK_START) {  // the driver starts the CPU with the slow clock of the crystal
        REG(PMU_MAX_RES) = 0x7fffffff;
        REG(CC_CLOCK) |= CC_CLOCK_REQ_M;
    }
    uint32_t result = unpack((const uint8_t *)(job + 1), job->packed_bytes, (uint8_t *)out, job->bytes, job->crc,
                             (void *)job->work);
    if (result == UNPACK_OK)
        move_words(out, (const uint8_t *)(job->out + job->bytes) - job->moves, job->moves, job->out);
    job->result = result;
    __asm volatile("dsb");
    if (job->then == UNPACK_RETURN)
        return result;
    if (job->then == UNPACK_START) {
        REG(CC_CLOCK) &= ~CC_CLOCK_REQ_M;
        REG(PMU_MAX_RES) = resources;
    }
    if (job->then == UNPACK_START && result == UNPACK_OK)  // as the CPU does after a reset
        __asm volatile("msr msp, %0\n mvn lr, #0\n bx %1" ::"r"(out[0]), "r"(out[1]));
    for (;;)
        __asm volatile("wfi");
}

__attribute__((naked, used, section(".entry"))) void entry(void) {
    __asm volatile(
        "push {r4-r11, lr}\n"  // GCC does not keep the registers of the range decoder
        "ldr r0, 2f\n"
        "1: add r0, pc\n"
        "bl run\n"
        "pop {r4-r11, pc}\n"
        ".align 2\n"
        "2: .word job - (1b + 4)\n");
}
#endif
