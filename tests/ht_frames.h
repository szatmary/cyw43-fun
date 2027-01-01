// What tests/ht.c and tests/ht.py tell each other
#pragma once
#include <stdint.h>

enum { MOST = 4800, PARTS = 8, STEPS = 400 };  // bytes; frames of an aggregate; lines of its trace

typedef struct {
    uint32_t us;
    uint16_t kind, part, status, bytes;  // KIND at the header, the others at the end
    uint8_t plcp[6];
    uint8_t good;  // the checksum
    int8_t dbm;
    uint8_t head[40];
} heard_t;
typedef struct {
    uint16_t rate, ofdm, lsig, bytes, control, count, gap_us;
    uint16_t busy;             // writes to the sample memory while it is on air
    uint16_t word, late_us;    // replaces this 16-bit word, 0 = none, so long after the start
    uint16_t trace;            // what changes while the first one is on air goes to `steps`
} send_t;
typedef struct {
    uint16_t rate, ofdm, lsig, count, parts;
    uint16_t at[PARTS], bytes[PARTS], after_us[PARTS];  // in `frame`, with a PLCP header each; handed over so late
} send_parts_t;
typedef struct {
    uint16_t length, bytes, status, kind;
    uint8_t raw[64];
} part_t;
