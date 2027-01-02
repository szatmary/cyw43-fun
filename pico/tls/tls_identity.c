// SPDX-License-Identifier: MIT
#include "tls_identity.h"
#include <errno.h>
#include <string.h>
#include "../../firmware/crypto/monocypher.h"

// ---- PEM or DER ---------------------------------------------------------------------------------

typedef struct {
    const uint8_t *at, *end;
    bool text;            // base64, else the bytes themselves
    uint32_t held, bits;  // of base64: what has not made a byte yet
    uint32_t padding;     // = at its end, so many
} source_t;

static int digit(uint8_t c) {  // of base64. -1 = none
    static const char digits[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const char *p = c ? memchr(digits, c, 64) : NULL;
    return p ? p - digits : -1;
}

// Up to `most` bytes. Fewer = the source has ended, -1 = it is malformed
static int take(source_t *s, uint8_t *to, uint32_t most) {
    uint32_t n = 0;
    if (!s->text) {
        n = most < (uint32_t)(s->end - s->at) ? most : (uint32_t)(s->end - s->at);
        memcpy(to, s->at, n);
        s->at += n;
        return n;
    }
    while (n < most && s->at < s->end) {
        uint8_t c = *s->at++;
        if (c == '\n' || c == '\r' || c == ' ' || c == '\t')
            continue;
        if (c == '=') {
            if (++s->padding > 2)
                return -1;
            continue;
        }
        if (digit(c) < 0 || s->padding)  // nothing follows the = at the end
            return -1;
        s->held = s->held << 6 | digit(c);
        s->bits += 6;
        if (s->bits >= 8) {
            s->bits -= 8;
            to[n++] = s->held >> s->bits;
        }
    }
    return n;
}

static const uint8_t *find(const uint8_t *at, const uint8_t *end, const char *text) {
    uint32_t n = strlen(text);
    for (; end - at >= (int32_t)n; at++)
        if (!memcmp(at, text, n))
            return at;
    return NULL;
}

// The next block of PEM from *at on, if its title ends with `kind`: what is between its two lines. *at goes behind it.
// False = there is none
static bool block(const uint8_t **at, const uint8_t *end, const char *kind, source_t *s) {
    for (;;) {
        const uint8_t *begin = find(*at, end, "-----BEGIN "), *title_end = begin ? find(begin + 11, end, "-----") : NULL;
        const uint8_t *last = title_end ? find(title_end + 5, end, "-----END ") : NULL;
        if (!last)
            return false;
        *at = last + 9;
        uint32_t n = strlen(kind);
        if (title_end - begin - 11 >= (int32_t)n && !memcmp(title_end - n, kind, n)) {
            *s = (source_t){.at = title_end + 5, .end = last, .text = true};
            return true;
        }
    }
}

// ---- Certificates -------------------------------------------------------------------------------

// One certificate from s. 1 = good, 0 = malformed, -1 = put() has refused
static int certificate(source_t *s, identity_put_t put, void *to) {
    uint8_t part[IDENTITY_PART], head[4];
    if (take(s, head, 4) != 4 || head[0] != 0x30 || head[1] != 0x82)  // a SEQUENCE of 256 bytes or more, as all of them are
        return 0;
    uint32_t left = head[2] << 8 | head[3], all = 4 + left;
    if (all > 0xffff)
        return 0;
    if (!put(to, (uint8_t[2]){all >> 8, all}, 2) || !put(to, head, 4))
        return -1;
    while (left) {
        int n = take(s, part, left < sizeof part ? left : sizeof part);
        if (n <= 0)
            return 0;
        if (!put(to, part, n))
            return -1;
        left -= n;
    }
    return 1;
}

int identity_chain(const uint8_t *from, uint32_t n, identity_put_t put, void *to) {
    const uint8_t *at = from, *end = from + n;
    source_t s = {.at = from, .end = end};
    int count = 0, good = 1;
    if (n && from[0] == 0x30) {
        while (good > 0 && s.at < s.end && ++count)
            good = certificate(&s, put, to);
    } else {
        uint8_t more;
        while (good > 0 && block(&at, end, "CERTIFICATE", &s) && ++count) {
            good = certificate(&s, put, to);
            if (good > 0 && take(&s, &more, 1))  // something follows it inside its block
                good = 0;
        }
    }
    return good > 0 ? count : good;
}

// ---- Key ----------------------------------------------------------------------------------------

typedef struct {
    const uint8_t *at, *end;
    bool bad;
    bool *cut;  // an element was longer than what there is
} der_t;

// The contents of the next element, which has to have this tag. If its length goes beyond `end`, it is cut there: a key of
// RSA is longer than what we read of it, and we only want to say that it is one
static der_t element(der_t *d, uint8_t tag) {
    if (d->bad || d->end - d->at < 2 || d->at[0] != tag) {
        d->bad = true;
        return (der_t){.bad = true};
    }
    uint32_t n = d->at[1], head = 2;
    if (n & 0x80) {
        uint32_t more = n & 0x7f;
        if (!more || more > 2 || d->end - d->at < (int32_t)(2 + more)) {
            d->bad = true;
            return (der_t){.bad = true};
        }
        n = more == 1 ? d->at[2] : d->at[2] << 8 | d->at[3];
        head += more;
    }
    const uint8_t *begin = d->at + head;
    *d->cut |= n > (uint32_t)(d->end - begin);
    d->at = n < (uint32_t)(d->end - begin) ? begin + n : d->end;
    return (der_t){begin, d->at, false, d->cut};
}

static bool is(const der_t *d, const uint8_t *bytes, uint32_t n) {
    return !d->bad && (uint32_t)(d->end - d->at) == n && !memcmp(d->at, bytes, n);
}

static const uint8_t EC_KEY[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1};  // id-ecPublicKey
static const uint8_t P256[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7};  // prime256v1

// ECPrivateKey (RFC 5915), after its version. curve_known: PKCS #8 around it has named the curve
static int ec_key(der_t key, bool curve_known, uint8_t secret[32]) {
    der_t number = element(&key, 4);
    if (key.bad)
        return EINVAL;
    if (key.at < key.end && key.at[0] == 0xa0) {
        der_t parameters = element(&key, 0xa0), curve = element(&parameters, 6);
        if (parameters.bad)
            return EINVAL;
        if (!is(&curve, P256, sizeof P256))
            return ENOTSUP;
        curve_known = true;
    }
    if (!curve_known || number.end - number.at != 32)
        return ENOTSUP;
    if (*key.cut)
        return EINVAL;
    memcpy(secret, number.at, 32);
    return 0;
}

static int read_key(const uint8_t *from, uint32_t n, uint8_t secret[32]) {
    bool cut = false;
    der_t all = {from, from + n, false, &cut}, key = element(&all, 0x30), version = element(&key, 2);
    if (key.bad || version.end - version.at != 1)
        return EINVAL;
    if (version.at[0] == 1)
        return ec_key(key, false, secret);
    if (version.at[0] != 0)
        return EINVAL;
    if (key.at < key.end && key.at[0] == 2)  // RSAPrivateKey goes on with its modulus
        return ENOTSUP;
    der_t kind = element(&key, 0x30), name = element(&kind, 6), curve = element(&kind, 6), inner = element(&key, 4);
    if (name.bad)
        return EINVAL;
    if (!is(&name, EC_KEY, sizeof EC_KEY) || !is(&curve, P256, sizeof P256))
        return ENOTSUP;
    der_t inner_key = element(&inner, 0x30), inner_version = element(&inner_key, 2);
    if (inner_key.bad || !is(&inner_version, (uint8_t[]){1}, 1))
        return EINVAL;
    return ec_key(inner_key, true, secret);
}

int identity_key(const uint8_t *from, uint32_t n, uint8_t secret[32]) {
    uint8_t der[256];  // of a key for a curve. Of a longer one we only need the beginning, to say what it is
    const uint8_t *at = from;
    source_t s = {.at = from, .end = from + n};
    if (!(n && from[0] == 0x30) && !block(&at, from + n, "PRIVATE KEY", &s))
        return EINVAL;
    int bytes = take(&s, der, sizeof der), e = bytes < 0 ? EINVAL : read_key(der, bytes, secret);
    crypto_wipe(der, sizeof der);
    return e;
}
