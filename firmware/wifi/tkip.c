#include "tkip.h"
#include <stdbool.h>
#include <string.h>

enum { HEAD = 24, NUMBER = 8, MICHAEL = 8 };

// ---- a key for each frame, IEEE 802.11, 12.5.2.5 -------------------------------------------------

static uint16_t box[256];  // from the S-box of AES: two and three times its value

static void make_box(void) {
    uint8_t p = 1, q = 1;  // q is always 1 / p
    do {
        p ^= p << 1 ^ (p & 0x80 ? 0x1b : 0);
        q ^= q << 1, q ^= q << 2, q ^= q << 4;
        if (q & 0x80)
            q ^= 9;
        uint32_t w = q * 0x101u;
        uint8_t s = q ^ w >> 7 ^ w >> 6 ^ w >> 5 ^ w >> 4 ^ 0x63, two = s << 1 ^ (s & 0x80 ? 0x1b : 0);
        box[p] = two << 8 | (two ^ s);
    } while (p != 1);
    box[0] = 0xc6a5;
}

static uint16_t word(const uint8_t *p) {
    return p[0] | p[1] << 8;
}

static uint16_t change(uint16_t v) {
    uint16_t high = box[v >> 8];
    return box[v & 255] ^ (high >> 8 | high << 8);
}

static uint16_t turn(uint16_t v) {
    return v >> 1 | v << 15;
}

void tkip_mix(const uint8_t key[16], const uint8_t from[6], uint32_t high, uint16_t low, uint8_t rc4[16]) {
    if (!box[0])
        make_box();
    uint16_t k[8], p[6] = {high, high >> 16, word(from), word(from + 2), word(from + 4)};
    for (int i = 0; i < 8; i++)
        k[i] = word(key + 2 * i);
    for (int i = 0; i < 8; i++) {
        for (int j = 0; j < 5; j++)
            p[j] += change(p[(j + 4) % 5] ^ k[(i & 1) + 2 * j % 8]);
        p[4] += i;
    }
    p[5] = p[4] + low;
    for (int j = 0; j < 6; j++)
        p[j] += change(p[(j + 5) % 6] ^ k[j]);
    for (int j = 0; j < 6; j++)
        p[j] += turn(p[(j + 5) % 6] ^ (j < 2 ? k[6 + j] : 0));
    rc4[0] = low >> 8, rc4[1] = (low >> 8 | 0x20) & 0x7f, rc4[2] = low, rc4[3] = (p[5] ^ k[0]) >> 1;
    for (int j = 0; j < 6; j++)
        rc4[4 + 2 * j] = p[j], rc4[5 + 2 * j] = p[j] >> 8;
}

static void rc4(const uint8_t key[16], uint8_t *p, uint32_t n) {
    uint8_t s[256], j = 0, i = 0;
    for (int k = 0; k < 256; k++)
        s[k] = k;
    for (int k = 0; k < 256; k++) {
        uint8_t v = s[k];
        j += v + key[k & 15];
        s[k] = s[j], s[j] = v;
    }
    for (j = 0; n--; p++) {
        uint8_t v = s[++i];
        j += v;
        s[i] = s[j], s[j] = v;
        *p ^= s[(uint8_t)(s[i] + v)];
    }
}

// ---- what proves that a frame is right ----------------------------------------------------------

static uint32_t crc(const uint8_t *p, uint32_t n) {
    uint32_t c = ~0u;
    while (n--) {
        c ^= *p++;
        for (int k = 0; k < 8; k++)
            c = c >> 1 ^ (c & 1 ? 0xedb88320u : 0);
    }
    return ~c;
}

typedef struct {
    uint32_t left, right, part, bytes;
} michael_t;

static uint32_t rotate(uint32_t v, int by) {
    return v << by | v >> (32 - by);
}

static void add(michael_t *m, const uint8_t *p, uint32_t n) {
    for (; n--; p++) {
        m->part |= (uint32_t)*p << 8 * (m->bytes & 3);
        if (++m->bytes & 3)
            continue;
        uint32_t l = m->left ^ m->part, r = m->right;
        r ^= rotate(l, 17), l += r;
        r ^= (l & 0xff00ff00) >> 8 | (l & 0x00ff00ff) << 8, l += r;
        r ^= rotate(l, 3), l += r;
        r ^= rotate(l, 30), l += r;
        m->left = l, m->right = r, m->part = 0;
    }
}

// head: 16 bytes before the content, or NULL
void tkip_michael(const uint8_t key[8], const uint8_t *head, const uint8_t *p, uint32_t n, uint8_t out[8]) {
    static const uint8_t end[8] = {0x5a};
    michael_t m = {0};
    memcpy(&m.left, key, 4), memcpy(&m.right, key + 4, 4);
    if (head)
        add(&m, head, 16);
    add(&m, p, n);
    add(&m, end, 8 - (m.bytes & 3));  // at least four zeros after the first byte, and whole words
    memcpy(out, &m.left, 4), memcpy(out + 4, &m.right, 4);
}

// ---- a frame -----------------------------------------------------------------------------------

tkip_t tkip_open(const uint8_t key[TKIP_KEY], uint8_t *f, uint32_t n) {
    uint8_t *h = f + HEAD, *p = h + NUMBER, own[16], proof[MICHAEL], head[16] = {0};
    uint32_t high;
    memcpy(&high, h + 4, 4);
    tkip_mix(key, f + 10, high, h[0] << 8 | h[2], own);
    rc4(own, p, n + TKIP_PROOF);
    uint32_t c = crc(p, n + MICHAEL);
    if (memcmp(&c, p + n + MICHAEL, 4))
        return TKIP_BROKEN;
    memcpy(head, f + 4, 6), memcpy(head + 6, f + 16, 6);  // to and from, then the priority, which is 0 here
    tkip_michael(key + 16, head, p, n, proof);  // the access point's half; the other one is for our own frames
    uint8_t other = 0;
    for (int i = 0; i < MICHAEL; i++)
        other |= proof[i] ^ p[n + i];
    return other ? TKIP_FORGED : TKIP_OK;
}
