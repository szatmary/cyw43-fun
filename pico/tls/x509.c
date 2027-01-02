// SPDX-License-Identifier: MIT
#include "x509.h"
#include <string.h>
#include "../../firmware/tls/spki.h"

enum {  // where in a certificate the next element is (RFC 5280, 4.1)
    CERTIFICATE, SIGNED, VERSION, SERIAL, ALGORITHM, ISSUER, VALIDITY, SUBJECT, KEY, REST, EXTENSIONS, EXTENSION, ID, VALUE,
    INSIDE,   // an extension that we know
    NOTHING,  // no element may follow
    OUTER_ALGORITHM, SIGNATURE, END,
};
enum { PLAIN, ALL_SIGNED, ONE_EXTENSION };                       // elements that are open
enum { SKIPPED, KEPT, NAME_HASHED, OPENED };                     // what happens to the content
enum { UNKNOWN, IGNORED, USAGE, NAMES, BASIC, LIMITS, PURPOSES };  // extensions
enum { MAY_SIGN = 0x80, MAY_SIGN_CERTIFICATES = 0x04, ALLOWED = 0xa0, REFUSED = 0xa1, DNS_NAME = 0x82, RSA_LEAST = 256 };

#define MIN(a, b) ((a) < (b) ? (a) : (b))

static void broke(x509_t *c) {
    c->now_in.fault = X509_DAMAGED;
}

// ---- Names --------------------------------------------------------------------------------------

static uint8_t small(uint8_t letter) {
    return letter >= 'A' && letter <= 'Z' ? letter + 32 : letter;
}

static bool same(const char *name, const uint8_t *other, uint32_t n) {  // capitals do not count
    for (; n; n--, name++, other++)
        if (small(*name) != small(*other) || !*name)
            return false;
    return !*name;
}

static bool matches(const char *name, const uint8_t *pattern, uint32_t n) {  // "*." is any first label, and only that
    const char *rest = strchr(name, '.');
    if (n > 2 && pattern[0] == '*' && pattern[1] == '.')
        return rest && rest != name && same(rest + 1, pattern + 2, n - 2);
    return same(name, pattern, n);
}

static bool within(const char *name, const uint8_t *limit, uint32_t n) {  // the name itself or one below it (RFC 5280, 4.2.1.10)
    uint32_t all = strlen(name);
    if (n > all || !same(name + all - n, limit, n))
        return false;
    return n == all || !n || limit[0] == '.' || name[all - n - 1] == '.';
}

// ---- Dates --------------------------------------------------------------------------------------

static bool moment(const uint8_t **p, const uint8_t *limit, int64_t *unix_time) {  // UTCTime or GeneralizedTime
    uint32_t tag, v[7] = {0};
    const uint8_t *end, *d = *p;
    if (!der_next(&d, limit, &tag, &end) || (tag != 0x17 && tag != 0x18) || end - d != (tag == 0x17 ? 13 : 15) || end[-1] != 'Z')
        return false;
    for (int i = tag == 0x17; i < 7; i++, d += 2) {
        if (d[0] < '0' || d[0] > '9' || d[1] < '0' || d[1] > '9')
            return false;
        v[i] = (d[0] - '0') * 10 + d[1] - '0';
    }
    int64_t year = tag == 0x17 ? (v[1] < 50 ? 2000 : 1900) + v[1] : v[0] * 100 + v[1];
    uint32_t month = v[2], day = v[3];
    if (year < 1 || month < 1 || month > 12 || day < 1 || day > 31 || v[4] > 23 || v[5] > 59 || v[6] > 60)
        return false;
    year -= month < 3;  // the year begins in March, so that the day of February that is not always there is its last
    int64_t in_year = (153 * (month + (month > 2 ? -3 : 9)) + 2) / 5 + day - 1, of_400 = year % 400;
    int64_t days = year / 400 * 146097 + of_400 * 365 + of_400 / 4 - of_400 / 100 + in_year - 719468;
    *unix_time = days * 86400 + v[4] * 3600 + v[5] * 60 + v[6];
    *p = end;
    return true;
}

static void dates(x509_t *c) {
    const uint8_t *p = c->buffer, *limit;
    int64_t from, to;
    if (!der_is(&p, c->buffer + c->kept, 0x30, &limit) || !moment(&p, limit, &from) || !moment(&p, limit, &to) || p != limit)
        return broke(c);
    c->now_in.late = from > c->now || to < c->now;
    c->now_in.until = to < 0 ? 0 : to > UINT32_MAX ? UINT32_MAX : to;
}

// ---- The parts of a certificate -----------------------------------------------------------------

static const struct {
    uint8_t der[15], bytes, kind;
    bool rsa;
} algorithms[] = {  // sha256WithRSAEncryption ... ecdsa-with-SHA256 ...
    {{0x30, 0x0d, 6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 0x0b, 5, 0}, 15, HASH_SHA256, true},
    {{0x30, 0x0d, 6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 0x0c, 5, 0}, 15, HASH_SHA384, true},
    {{0x30, 0x0d, 6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 0x0d, 5, 0}, 15, HASH_SHA512, true},
    {{0x30, 0x0a, 6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2}, 12, HASH_SHA256, false},
    {{0x30, 0x0a, 6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 3}, 12, HASH_SHA384, false},
    {{0x30, 0x0a, 6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 4}, 12, HASH_SHA512, false},
};

static void add_signed(x509_t *c, const uint8_t *data, uint32_t n) {
    if (c->now_in.part.kind)
        return hash_add(&c->hash, data, n);
    if (n > sizeof c->start - c->start_bytes)
        return broke(c);  // a serial number that is longer than any may be
    memcpy(c->start + c->start_bytes, data, n);
    c->start_bytes += n;
}

static void algorithm(x509_t *c) {  // from here on the hash is known
    for (uint32_t i = 0; i < sizeof algorithms / sizeof *algorithms; i++)
        if (c->kept == algorithms[i].bytes && !memcmp(c->buffer, algorithms[i].der, c->kept)) {
            c->now_in.part.kind = algorithms[i].kind;
            c->now_in.part.rsa = algorithms[i].rsa;
            memcpy(c->now_in.algorithm, c->buffer, c->kept);
            c->now_in.algorithm_bytes = c->kept;
            hash_start(&c->hash, algorithms[i].kind);
            return hash_add(&c->hash, c->start, c->start_bytes);
        }
    broke(c);
}

static void subject(x509_t *c) {
    uint8_t name[32];
    sha256_end(&c->name_hash, name);
    c->now_in.stray = c->count && memcmp(name, c->below.issuer, sizeof name);
}

static void key(x509_t *c) {
    tls_key_t k;
    if (!spki_key(c->buffer, c->kept, &k) || (k.kind == KEY_RSA && k.n_bytes < RSA_LEAST))
        return broke(c);
    if (!c->count) {
        hash_of(HASH_SHA256, c->buffer, c->kept, c->key_hash);
        c->key_known = true;
    } else if (!c->is_signed(c->buffer, c->kept, c->below.rsa, c->below.kind, c->below.hash, c->signature, c->below.signature_bytes))
        broke(c);
}

static void signature(x509_t *c) {  // a BIT STRING of whole bytes
    uint32_t n = c->kept - c->kept_head;
    if (!n || c->buffer[c->kept_head] || n - 1 > sizeof c->signature)
        return broke(c);
    memcpy(c->signature, c->buffer + c->kept_head + 1, n - 1);
    c->now_in.part.signature_bytes = n - 1;
}

// ---- Extensions ---------------------------------------------------------------------------------

static uint8_t extension(const uint8_t *id, uint32_t n) {  // 2.5.29.x
    static const uint8_t known[][2] = {{0x0f, USAGE},  {0x11, NAMES},    {0x13, BASIC},
                                       {0x1e, LIMITS}, {0x25, PURPOSES}, {0x20, IGNORED} /* policies */};
    if (n == 3 && id[0] == 0x55 && id[1] == 0x1d)
        for (uint32_t i = 0; i < sizeof known / sizeof *known; i++)
            if (id[2] == known[i][0])
                return known[i][1];
    return UNKNOWN;
}

static void inside(x509_t *c) {  // an element that has no others in it
    static const uint8_t servers[] = {0x2b, 6, 1, 5, 5, 7, 3, 1}, any[] = {0x55, 0x1d, 0x25, 0};
    const uint8_t *d = c->buffer + c->kept_head;
    uint32_t n = c->kept - c->kept_head, tag = c->buffer[0], deep = c->depth - c->inside;
    switch (c->kind) {
    case USAGE:
        if (!deep && tag == 3 && n > 1) {
            c->now_in.has_usage = true;
            c->now_in.usage = d[1];
        }
        break;
    case BASIC:
        if (deep == 1 && tag == 1)
            c->now_in.authority = n == 1 && d[0];
        if (deep == 1 && tag == 2) {
            c->now_in.has_path = true;
            c->now_in.path = n == 1 && d[0] < 0x80 ? d[0] : 0xff;
        }
        break;
    case NAMES:
        if (deep == 1 && tag == DNS_NAME && matches(c->name, d, n))
            c->now_in.named = true;
        break;
    case LIMITS:  // a list of each kind, of elements that begin with the name
        if (deep == 3 && tag == DNS_NAME && c->area == ALLOWED) {
            c->allowed_some = true;
            c->allowed |= within(c->name, d, n);
        }
        if (deep == 3 && tag == DNS_NAME && c->area == REFUSED && within(c->name, d, n))
            c->now_in.limited = true;
        break;
    case PURPOSES:
        if (deep == 1 && tag == 6)
            c->now_in.serves |= (n == sizeof servers && !memcmp(d, servers, n)) || (n == sizeof any && !memcmp(d, any, n));
        break;
    }
}

// ---- Element by element -------------------------------------------------------------------------

static void enter(x509_t *c, uint32_t end, uint8_t level, uint8_t after, uint8_t place) {
    if (c->depth == X509_DEPTH)
        return broke(c);
    c->ends[c->depth] = end;
    c->levels[c->depth] = level;
    c->after[c->depth++] = after;
    c->place = place;
    c->left = 0;
    c->how = OPENED;
}

static void leave(x509_t *c) {
    c->depth--;
    if (c->levels[c->depth] == ALL_SIGNED) {
        if (c->place != REST && c->place != NOTHING)
            return broke(c);  // it ends before its key
        c->hashing = false;
        hash_end(&c->hash, c->now_in.part.hash);
    }
    c->place = c->after[c->depth];
    if (c->levels[c->depth] == ONE_EXTENSION && c->kind == LIMITS && c->allowed_some && !c->allowed)
        c->now_in.limited = true;
}

static bool keep(x509_t *c) {  // with its head
    if (c->head_bytes + c->left > sizeof c->buffer)
        return false;
    memcpy(c->buffer, c->head, c->head_bytes);
    c->kept = c->kept_head = c->head_bytes;
    c->how = KEPT;
    return true;
}

static void must(x509_t *c, bool right) {
    if (!right)
        broke(c);
}

static void begin(x509_t *c, uint32_t tag, uint32_t length) {  // its head is complete
    uint32_t end = c->at + length, list = tag == 0x30;
    if (end > (c->depth ? c->ends[c->depth - 1] : c->size))
        return broke(c);
    c->left = length;
    c->how = SKIPPED;
    switch (c->place) {
    case CERTIFICATE:
        must(c, list && end == c->size);
        return enter(c, end, PLAIN, END, SIGNED);
    case SIGNED:
        must(c, list);
        add_signed(c, c->head, c->head_bytes);
        c->hashing = true;
        return enter(c, end, ALL_SIGNED, OUTER_ALGORITHM, VERSION);
    case VERSION:
        c->place = SERIAL;
        if (tag == 0xa0)
            return;  // whatever it says: what we know of later versions has rules of its own
        // fall through
    case SERIAL:
        must(c, tag == 2);
        c->place = ALGORITHM;
        return;
    case ALGORITHM:
    case VALIDITY:
    case KEY:
    case OUTER_ALGORITHM:
        return must(c, list && keep(c));
    case ISSUER:
    case SUBJECT:
        must(c, list);
        c->how = NAME_HASHED;
        sha256_start(&c->name_hash);
        return sha256_add(&c->name_hash, c->head, c->head_bytes);
    case REST:
        if (tag == 0xa3)
            return enter(c, end, PLAIN, NOTHING, EXTENSIONS);
        return must(c, tag == 0x81 || tag == 0x82);  // numbers of issuer and subject, which nobody uses
    case EXTENSIONS:
        must(c, list);
        return enter(c, end, PLAIN, NOTHING, EXTENSION);
    case EXTENSION:
        must(c, list);
        c->kind = UNKNOWN;
        c->critical = c->allowed_some = c->allowed = false;
        return enter(c, end, ONE_EXTENSION, EXTENSION, ID);
    case ID:
        must(c, tag == 6);
        if (!keep(c))
            c->place = VALUE;
        return;
    case VALUE:
        if (tag == 1)
            return must(c, keep(c));
        must(c, tag == 4);
        if (c->kind > IGNORED) {
            must(c, !(c->now_in.seen >> c->kind & 1));
            c->now_in.seen |= 1 << c->kind;
            c->now_in.has_purposes |= c->kind == PURPOSES;
            enter(c, end, PLAIN, NOTHING, INSIDE);
            c->inside = c->depth;
            return;
        }
        must(c, c->kind == IGNORED || !c->critical);
        c->place = NOTHING;
        return;
    case INSIDE:
        if (tag & 0x20) {
            if (c->depth == c->inside + 1)
                c->area = tag;
            return enter(c, end, PLAIN, INSIDE, INSIDE);
        }
        keep(c);  // one that is too long for us is none that we look at
        return;
    case SIGNATURE:
        return must(c, tag == 3 && keep(c));
    default:
        return broke(c);
    }
}

static void finish(x509_t *c) {  // its content is complete
    if (c->how == SKIPPED)
        return;  // its place has moved on at its head
    if (c->place == INSIDE)
        return inside(c);
    switch (c->place) {
    case ALGORITHM: algorithm(c); break;
    case ISSUER: sha256_end(&c->name_hash, c->now_in.part.issuer); break;
    case VALIDITY: dates(c); break;
    case SUBJECT: subject(c); break;
    case KEY: key(c); break;
    case ID: c->kind = extension(c->buffer + c->kept_head, c->kept - c->kept_head); break;
    case VALUE:
        c->critical = c->kept > c->kept_head && c->buffer[c->kept - 1];
        return;  // the value itself comes now
    case OUTER_ALGORITHM:
        must(c, c->kept == c->now_in.algorithm_bytes && !memcmp(c->buffer, c->now_in.algorithm, c->kept));
        break;
    case SIGNATURE: signature(c); break;
    default: return;
    }
    c->place++;
}

static bool goes_on(const x509_t *c) {  // with this certificate
    return !c->fault && !c->trusted && !c->now_in.fault && !c->now_in.stray;
}

void x509_bytes(x509_t *c, const uint8_t *data, uint32_t n) {
    for (uint32_t k; n && goes_on(c); data += k, n -= k) {
        k = c->left ? MIN(n, c->left) : 1;
        if (c->hashing)
            add_signed(c, data, k);
        c->at += k;
        if (c->left) {
            if (c->how == KEPT) {
                memcpy(c->buffer + c->kept, data, k);
                c->kept += k;
            } else if (c->how == NAME_HASHED)
                sha256_add(&c->name_hash, data, k);
            c->left -= k;
            if (!c->left)
                finish(c);
        } else {
            uint32_t length;
            c->head[c->head_bytes++] = *data;
            int head = der_head(c->head, c->head_bytes, &length);
            if (head < 0)
                broke(c);
            if (head > 0) {
                begin(c, c->head[0], length);
                c->head_bytes = 0;
                if (goes_on(c) && c->how != OPENED && !c->left)
                    finish(c);
            }
        }
        while (goes_on(c) && c->depth && c->at == c->ends[c->depth - 1])
            leave(c);
    }
}

// ---- The chain ----------------------------------------------------------------------------------

void x509_begin(x509_t *c, const char *name, uint32_t now, const tls_root_t *roots, uint32_t count, x509_signed_t is_signed) {
    memset(c, 0, sizeof *c);
    c->name = name;
    c->now = now;
    c->roots = roots;
    c->root_count = count;
    c->is_signed = is_signed;
    c->until = UINT32_MAX;
}

void x509_certificate(x509_t *c, uint32_t bytes) {
    memset(&c->now_in, 0, sizeof c->now_in);
    c->size = bytes;
    c->at = c->left = c->depth = c->head_bytes = c->start_bytes = 0;
    c->place = CERTIFICATE;
    c->hashing = false;
}

static uint8_t fault_of(const x509_t *c) {  // of a certificate that is complete
    if (c->now_in.fault || c->place != END || c->at != c->size)
        return X509_DAMAGED;
    if (!c->count) {  // the server's own
        if ((c->now_in.has_usage && !(c->now_in.usage & MAY_SIGN)) || (c->now_in.has_purposes && !c->now_in.serves))
            return X509_DAMAGED;
        return c->now_in.named ? X509_FINE : X509_NAME;
    }
    if (!c->now_in.authority || (c->now_in.has_usage && !(c->now_in.usage & MAY_SIGN_CERTIFICATES)))
        return X509_DAMAGED;
    if (c->now_in.has_path && c->now_in.path < c->count - 1)  // authorities below it
        return X509_DAMAGED;
    return c->now_in.limited ? X509_NAME : X509_FINE;
}

void x509_certificate_end(x509_t *c) {
    if (c->fault || c->trusted || c->now_in.stray)
        return;
    c->fault = fault_of(c);
    if (c->fault)
        return;
    c->late |= c->now_in.late;
    c->until = MIN(c->until, c->now_in.until);
    c->below = c->now_in.part;
    c->count++;
    for (const tls_root_t *r = c->roots; r < c->roots + c->root_count && !c->trusted; r++)
        if (!memcmp(r->name, c->below.issuer, sizeof r->name))
            c->trusted = c->is_signed(r->key, r->bytes, c->below.rsa, c->below.kind, c->below.hash, c->signature, c->below.signature_bytes);
}

x509_fault_t x509_end(x509_t *c) {
    if (c->fault || !c->count)
        return c->fault ? c->fault : X509_DAMAGED;
    return !c->trusted ? X509_TRUST : c->late ? X509_DATE : X509_FINE;
}
