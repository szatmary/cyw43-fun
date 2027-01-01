// What tests/ht.c and tests/ht.py tell each other
#pragma once
#include <stdint.h>

enum { MOST = 4800, PARTS = 8, STEPS = 400 };  // bytes; frames of an aggregate; lines of its trace

typedef struct {
    uint8_t name_bytes, name[32], id[6];  // id: of the access point, the BSSID
} network_t;
typedef struct {
    uint32_t us;
    uint16_t kind, part, status, bytes;  // KIND at the header, the others at the end
    uint8_t plcp[6];
    uint8_t good;  // the checksum
    int8_t dbm;
    uint8_t head[96];  // only zeros if it is not ours and no beacon
} heard_t;
typedef struct {
    uint16_t rate, ofdm, lsig, bytes, control, count, gap_us;
    uint16_t busy;             // writes to the sample memory while it is on air
    uint16_t word;             // takes this 16-bit word from a register, 0 = none
    uint16_t late_us;          // the MAC gets the frame only so long after the start, 0 = before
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
