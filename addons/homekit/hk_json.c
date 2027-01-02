// SPDX-License-Identifier: MIT
#include "hk_json.h"
#include <string.h>
#include "div64.h"

// ---- Reading ------------------------------------------------------------------------------------

enum { DEPTH_MAX = 16 };

static bool fail(json_in_t *j) {
    j->bad = true;
    return false;
}

static int peek(json_in_t *j) {  // the next character that is no space, -1 = none
    while (!j->bad && hk_left(&j->in)) {
        char c = hk_peek(&j->in, 0);
        if (c != ' ' && c != '\t' && c != '\r' && c != '\n')
            return (uint8_t)c;
        j->in.at++;
    }
    return -1;
}

static int next(json_in_t *j) {  // the very next character
    if (j->bad || !hk_left(&j->in))
        return -1;
    return j->in.data[j->in.at++ & j->in.mask];
}

static bool take(json_in_t *j, char c) {
    if (peek(j) != c)
        return fail(j);
    j->in.at++;
    return true;
}

static bool is_digit(int c) {
    return c >= '0' && c <= '9';
}

static bool is_hex(int c) {
    return is_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

// Escapes are checked, but left out of `to`: the names HomeKit uses have none
static bool text(json_in_t *j, char *to, uint32_t size) {
    uint32_t n = 0;
    if (!take(j, '"'))
        return false;
    for (;;) {
        int c = next(j);
        if (c < ' ')
            return fail(j);
        if (c == '"')
            break;
        if (c == '\\') {
            c = next(j);
            if (c == 'u') {
                for (int i = 0; i < 4; i++)
                    if (!is_hex(next(j)))
                        return fail(j);
            } else if (c <= 0 || !strchr("\"\\/bfnrt", c)) {
                return fail(j);
            }
            c = '\\';
        }
        if (n + 1 < size)
            to[n++] = c;
        else if (size)
            to[0] = '\\';  // too long: equal to no name
    }
    if (size)
        to[n] = 0;
    return true;
}

static bool number(json_in_t *j, json_value_t *v) {
    enum { POWER_MAX = 1000 };

    int c = peek(j), power = 0, exponent = 0;
    *v = (json_value_t){.kind = JSON_NUMBER};
    if (c == '-') {
        v->negative = true;
        j->in.at++;
    }
    bool fraction = false;
    uint32_t count = 0;
    for (;; count++) {
        c = hk_left(&j->in) ? hk_peek(&j->in, 0) : -1;
        if (c == '.' && !fraction && count) {
            fraction = true;
            j->in.at++;
            c = hk_left(&j->in) ? hk_peek(&j->in, 0) : -1;
            if (!is_digit(c))
                return fail(j);
        }
        if (!is_digit(c))
            break;
        if (count == 1 && !v->digits && !fraction)  // 01
            return fail(j);
        j->in.at++;
        if (v->digits <= (UINT64_MAX - 9) / 10) {
            v->digits = v->digits * 10 + c - '0';
            power -= fraction;
        } else {  // more digits than anybody needs
            power += !fraction;
        }
        if (power > POWER_MAX)
            return fail(j);
    }
    if (!count)
        return fail(j);
    if (c == 'e' || c == 'E') {
        j->in.at++;
        bool down = false;
        c = next(j);
        if (c == '+' || c == '-') {
            down = c == '-';
            c = next(j);
        }
        if (!is_digit(c))
            return fail(j);
        for (;;) {
            exponent = exponent * 10 + c - '0';
            if (exponent > POWER_MAX)
                return fail(j);
            c = hk_left(&j->in) ? hk_peek(&j->in, 0) : -1;
            if (!is_digit(c))
                break;
            j->in.at++;
        }
        power += down ? -exponent : exponent;
    }
    v->power = power;
    return true;
}

static bool word(json_in_t *j, const char *w) {
    for (; *w; w++)
        if (next(j) != *w)
            return fail(j);
    return true;
}

static bool simple(json_in_t *j, json_value_t *v) {
    int c = peek(j);
    *v = (json_value_t){.kind = JSON_NULL};
    switch (c) {
    case '"':
        v->kind = JSON_TEXT;
        return text(j, NULL, 0);
    case 't':
        *v = (json_value_t){.kind = JSON_BOOL, .digits = 1};
        return word(j, "true");
    case 'f':
        v->kind = JSON_BOOL;
        return word(j, "false");
    case 'n':
        return word(j, "null");
    default:
        return number(j, v);
    }
}

// Objects and arrays inside of each other, without calling itself
static bool skip(json_in_t *j) {
    uint32_t objects = 0, depth = 0;  // a bit for each level: 1 = object
    json_value_t v;
    for (bool after_value = false;;) {
        int c = peek(j);
        bool object = objects & 1;
        if (after_value && c == ',') {
            j->in.at++;
            after_value = false;
            c = peek(j);
        } else if (depth && (c == '}' || c == ']')) {  // an empty one, or after its last value
            if ((c == '}') != object)
                return fail(j);
            j->in.at++;
            objects >>= 1;
            if (!--depth)
                return true;
            after_value = true;
            continue;
        } else if (after_value) {
            return fail(j);
        }
        if (object && (!text(j, NULL, 0) || !take(j, ':')))
            return false;
        c = peek(j);
        if (c == '{' || c == '[') {
            if (++depth > DEPTH_MAX)
                return fail(j);
            objects = objects << 1 | (c == '{');
            j->in.at++;
            // an empty one may end at once
            if (peek(j) == ',')
                return fail(j);
            continue;
        }
        if (!simple(j, &v))
            return false;
        after_value = true;
    }
}

bool json_open(json_in_t *j, char bracket) {
    return take(j, bracket);
}

bool json_next(json_in_t *j, bool *first, char *key, uint32_t size) {
    int c = peek(j);
    if (c == (size ? '}' : ']')) {
        j->in.at++;
        return false;
    }
    if (!*first && !take(j, ','))
        return false;
    *first = false;
    if (size)
        return text(j, key, size) && take(j, ':');
    return peek(j) >= 0 || fail(j);
}

bool json_value(json_in_t *j, json_value_t *v) {
    int c = peek(j);
    if (c != '{' && c != '[')
        return simple(j, v);
    *v = (json_value_t){.kind = c == '{' ? JSON_OBJECT : JSON_ARRAY};
    return skip(j);
}

bool json_end(json_in_t *j) {
    return peek(j) < 0 && !j->bad;
}

bool json_to_uint(const json_value_t *v, uint64_t *n) {
    uint64_t x = v->digits;
    if ((v->kind != JSON_NUMBER && v->kind != JSON_BOOL) || (v->negative && x))
        return false;
    for (int p = v->power; x && p < 0; p++) {  // 50.0
        uint32_t rest;
        x = cyw_div64(x, 10, &rest);  // not the compiler's division, which is 0.9 KB
        if (rest)
            return false;
    }
    for (int p = v->power; x && p > 0; p--) {
        if (x > UINT64_MAX / 10)
            return false;
        x *= 10;
    }
    *n = x;
    return true;
}

bool json_to_int(const json_value_t *v, int32_t *n) {
    json_value_t size = *v;
    uint64_t x;
    size.negative = false;
    if (!json_to_uint(&size, &x) || x > (uint64_t)INT32_MAX + v->negative)
        return false;
    *n = v->negative ? -(int64_t)x : (int64_t)x;
    return true;
}

bool json_to_float(const json_value_t *v, float *f) {
    if (v->kind != JSON_NUMBER && v->kind != JSON_BOOL)
        return false;
    float x = v->digits, scale = 1;
    int p = v->power;
    for (; x != 0 && p < 0 && p > -60; p++)
        scale *= 10;
    if (p < 0 && x != 0)  // less than a float can tell from 0
        x = 0;
    x /= scale;
    for (; x != 0 && p > 0; p--) {
        x *= 10;
        if (x > 3.4e38f)
            return false;
    }
    *f = v->negative ? -x : x;
    return true;
}

// ---- Writing ------------------------------------------------------------------------------------

void json_put_text(hk_out_t *o, const char *t) {
    hk_put(o, "\"", 1);
    for (; *t; t++) {
        uint8_t c = *t;
        char escape[6] = {'\\', 'u', '0', '0', '0' + (c >> 4), "0123456789abcdef"[c & 15]};
        if (c == '"' || c == '\\') {
            escape[1] = c;
            hk_put(o, escape, 2);
        } else if (c < ' ') {
            hk_put(o, escape, 6);
        } else {
            hk_put(o, t, 1);
        }
    }
    hk_put(o, "\"", 1);
}

void json_put_float(hk_out_t *o, float f) {
    if (f < 0) {
        hk_put(o, "-", 1);
        f = -f;
    }
    int zeros = 0;  // for numbers that are too long for 32 bits
    for (; f >= 4e9f; zeros++)
        f /= 10;
    uint32_t whole = f, scale = 1;
    for (uint32_t w = whole; w < 1000000 && !zeros; w = w ? w * 10 : 1)
        scale *= 10;
    uint32_t part = (f - whole) * scale + 0.5f;
    if (part >= scale) {
        whole++;
        part = 0;
    }
    char digits[10];
    int n = sizeof digits;
    do {
        digits[--n] = '0' + whole % 10;
        whole /= 10;
    } while (whole);
    hk_put(o, digits + n, sizeof digits - n);
    while (zeros--)
        hk_put(o, "0", 1);
    if (!part)
        return;
    hk_put(o, ".", 1);
    for (; part; part %= scale) {
        scale /= 10;
        char c = '0' + part / scale;
        hk_put(o, &c, 1);
    }
}
