// SPDX-License-Identifier: MIT
#include "certificates.h"
#include <string.h>
#include "hs/chain.h"
#include "inner.h"
#include "rsa.h"

const br_hash_class *const certificate_hashes[3] = {&br_sha256_vtable, &br_sha384_vtable, &br_sha512_vtable};

static br_x509_minimal_context checker;
static br_x509_trust_anchor anchors[TLS_ROOTS];

// The issuer of each certificate that the server sends is looked up by the Pico, which has all the roots
static struct {
    const br_x509_class *vtable;
    tls_find_root_t find;
    tls_decide_t decide;
    uint32_t n, roots, certificates;
    bool asked;
    uint8_t head[600];  // the beginning of a certificate
    uint8_t names[TLS_ROOTS][256], keys[TLS_ROOTS][TLS_KEY_BYTES];
} look;

static struct {
    uint32_t now;  // Unix time
    bool wrong;    // of one certificate. The check goes on all the same, to find other faults
} dates;
static verdict_t verdict;

// ---- Roots --------------------------------------------------------------------------------------

// One DER element: its tag, the content goes to *p up to *end. False if it is not all there
static bool der(const uint8_t **p, const uint8_t *limit, uint32_t tag, const uint8_t **end) {
    const uint8_t *a = *p;
    if (limit - a < 2 || a[0] != tag)
        return false;
    uint32_t n = a[1], k = n & 0x7f;
    a += 2;
    if (n & 0x80) {
        if (k > 2 || limit - a < (int)k)
            return false;
        for (n = 0; k; k--)
            n = n << 8 | *a++;
    }
    *p = a;
    *end = a + n;
    return true;
}

static bool public_key(br_x509_pkey *to, uint8_t *key, uint32_t len) {
    static const uint8_t rsa[] = {6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1};
    static const uint8_t p256[] = {6, 7,    0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1, 6,
                                   8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3,    1, 7};
    static const uint8_t p384[] = {6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2,
                                   1, 6, 5,    0x2b, 0x81, 4,    0,    0x22};
    const uint8_t *p = key, *limit = key + len, *end, *kind, *kind_end;
    if (!der(&p, limit, 0x30, &end) || end > limit)
        return false;
    limit = end;
    kind = p;
    if (!der(&kind, limit, 0x30, &kind_end) || kind_end > limit)
        return false;
    p = kind_end;
    if (!der(&p, limit, 3, &end) || end > limit || p >= end || *p++)
        return false;
    uint32_t n = kind_end - kind;
    if (n >= sizeof rsa && !memcmp(kind, rsa, sizeof rsa)) {
        if (!der(&p, limit, 0x30, &end) || end > limit)
            return false;
        limit = end;
        if (!der(&p, limit, 2, &end) || end > limit)
            return false;
        to->key_type = BR_KEYTYPE_RSA;
        to->key.rsa.n = (uint8_t *)p;
        to->key.rsa.nlen = end - p;
        p = end;
        if (!der(&p, limit, 2, &end) || end > limit)
            return false;
        to->key.rsa.e = (uint8_t *)p;
        to->key.rsa.elen = end - p;
        return true;
    }
    bool a = n == sizeof p256 && !memcmp(kind, p256, n),
         b = n == sizeof p384 && !memcmp(kind, p384, n);
    to->key_type = BR_KEYTYPE_EC;
    to->key.ec.curve = a ? BR_EC_secp256r1 : BR_EC_secp384r1;
    to->key.ec.q = (uint8_t *)p;
    to->key.ec.qlen = end - p;
    return a || b;
}

// ---- The key in a certificate --------------------------------------------------------------------
// BearSSL gives no key when its check has failed. So that the hash and the key that proves the handshake are of the same
// bytes, both always come from here if the program decides

typedef struct {
    uint8_t data[TLS_KEY_BYTES];  // the element in work, in the end SubjectPublicKeyInfo
    uint32_t bytes, skip;
    uint32_t place;  // in order[]
} key_finder_t;
enum { INNER = 2, KEY = 7, FOUND };

static bool find_key(key_finder_t *f, const uint8_t *b, uint32_t len) {  // the next bytes of a certificate. True = it is there
    // Certificate and TBSCertificate are entered, then: serial number, algorithm, issuer, dates, subject, key
    static const uint8_t order[] = {0x30, 0x30, 2, 0x30, 0x30, 0x30, 0x30, 0x30};
    while (len && f->place < FOUND && f->bytes < sizeof f->data) {
        uint32_t n = len < f->skip ? len : f->skip;
        f->skip -= n;
        b += n;
        len -= n;
        if (!len)
            break;
        f->data[f->bytes++] = *b++;
        len--;
        const uint8_t *p = f->data, *end;
        bool version = f->place == INNER && f->data[0] == 0xa0;
        if (!der(&p, f->data + f->bytes, version ? 0xa0 : order[f->place], &end))
            continue;  // its head is not complete. If it never will be, data[] gets full
        uint32_t all = end - f->data;
        if (f->place == KEY) {
            if (f->bytes == all)
                f->place = FOUND;
            continue;
        }
        f->skip = f->place < INNER ? 0 : all - f->bytes;
        f->bytes = 0;
        f->place += !version;
    }
    return f->place == FOUND;
}

static struct {
    key_finder_t finder;
    br_x509_pkey key;
} server;

static void look_up(void) {  // as soon as the issuer is in look.head[]
    const uint8_t *p = look.head, *limit = p + look.n, *end;
    if (!der(&p, limit, 0x30, &end) || !der(&p, limit, 0x30, &end))
        return;
    if (der(&p, limit, 0xa0, &end))  // the version
        p = end;
    for (int k = 0; k < 2; k++) {  // serial number, algorithm
        if (p >= limit || !der(&p, limit, k ? 0x30 : 2, &end))
            return;
        p = end;
    }
    const uint8_t *name = p;
    if (p >= limit || !der(&p, limit, 0x30, &end) || end > limit)
        return;
    look.asked = true;
    uint32_t n = end - name;
    for (uint32_t k = 0; k < look.roots; k++)
        if (anchors[k].dn.len == n && !memcmp(anchors[k].dn.data, name, n))
            return;
    if (n > sizeof look.names[0])
        return;
    uint8_t sum[32];
    hash_of(HASH_SHA256, name, n, sum);
    for (uint32_t index = 0; look.roots < TLS_ROOTS; index++) {
        uint32_t r = look.roots, len = look.find(sum, index, look.keys[r]);
        if (!len || len > TLS_KEY_BYTES)
            break;
        memcpy(look.names[r], name, n);
        anchors[r].dn.data = look.names[r];
        anchors[r].dn.len = n;
        anchors[r].flags = BR_X509_TA_CA;
        if (public_key(&anchors[r].pkey, look.keys[r], len))
            checker.trust_anchors_num = ++look.roots;
    }
}

static void x_start_chain(const br_x509_class **c, const char *name) {
    checker.vtable->start_chain(&checker.vtable, name);
}

static void x_start_cert(const br_x509_class **c, uint32_t len) {
    look.n = 0;
    look.asked = false;
    look.certificates++;
    checker.vtable->start_cert(&checker.vtable, len);
}

static void x_append(const br_x509_class **c, const unsigned char *b, size_t len) {
    if (!look.asked && look.n < sizeof look.head) {
        uint32_t k = len < sizeof look.head - look.n ? len : sizeof look.head - look.n;
        memcpy(look.head + look.n, b, k);
        look.n += k;
        look_up();
    }
    if (look.certificates == 1 && server.finder.place != FOUND && find_key(&server.finder, b, len)) {
        verdict.known = public_key(&server.key, server.finder.data, server.finder.bytes);
        hash_of(HASH_SHA256, server.finder.data, server.finder.bytes, verdict.key_hash);
    }
    checker.vtable->append(&checker.vtable, b, len);
}

static void x_end_cert(const br_x509_class **c) {
    checker.vtable->end_cert(&checker.vtable);
}

static hs_fault_t fault_of(unsigned error) {
    switch (error) {
    case 0: return (hs_fault_t){0, HS_FINE};
    case BR_ERR_X509_EXPIRED: return (hs_fault_t){CERTIFICATE_EXPIRED, HS_DATE};
    case BR_ERR_X509_NOT_TRUSTED: return (hs_fault_t){UNKNOWN_CA, HS_TRUST};
    case BR_ERR_X509_BAD_SERVER_NAME: return (hs_fault_t){BAD_CERTIFICATE, HS_NAME};
    case BR_ERR_X509_UNSUPPORTED:
    case BR_ERR_X509_CRITICAL_EXTENSION: return (hs_fault_t){UNSUPPORTED_CERTIFICATE, HS_DAMAGED};
    default: return (hs_fault_t){BAD_CERTIFICATE, HS_DAMAGED};
    }
}

static unsigned x_end_chain(const br_x509_class **c) {
    unsigned fault = checker.vtable->end_chain(&checker.vtable);
    if (!fault && dates.wrong)
        fault = BR_ERR_X509_EXPIRED;
    verdict.fault = fault_of(fault).error;
    if (!look.decide || (!verdict.known && fault))
        return fault;
    if (!verdict.known)
        return BR_ERR_BAD_SIGNATURE;  // a kind of key that we cannot use. Without decide() that comes out later
    if (look.decide(verdict.key_hash, verdict.fault))
        return 0;
    return fault ? fault : BR_ERR_X509_NOT_TRUSTED;
}

static const br_x509_pkey *x_get_pkey(const br_x509_class *const *c, unsigned *usages) {
    const br_x509_pkey *key = checker.vtable->get_pkey(&checker.vtable, usages);
    if (!look.decide)
        return key;
    if (verdict.fault && usages)  // NULL when it only wants the key
        *usages = BR_KEYTYPE_SIGN;
    return &server.key;
}

static const br_x509_class with_look_up = {sizeof look, x_start_chain, x_start_cert, x_append,
                                           x_end_cert,  x_end_chain,   x_get_pkey};

// ---- Signatures in certificates, as BearSSL asks for them ---------------------------------------

uint32_t certificates_rsa(const unsigned char *x, size_t xl, const unsigned char *oid, size_t hash_len, const br_rsa_public_key *k,
                          unsigned char *hash) {
    rsa_t s;
    uint8_t *out = (uint8_t *)s.t;  // not needed any more by then
    size_t n = rsa_public(&s, out, x, xl, k->n, k->nlen, k->e, k->elen);
    return n && br_rsa_pkcs1_sig_unpad(out, n, oid, hash_len, hash);
}

static tls_key_t curve_key(const br_ec_public_key *k) {
    key_kind_t kind = k->curve == BR_EC_secp256r1 ? KEY_P256 : k->curve == BR_EC_secp384r1 ? KEY_P384 : KEY_NONE;
    return (tls_key_t){.kind = kind, .n = k->q, .n_bytes = k->qlen};
}

uint32_t certificates_ecdsa(const br_ec_impl *unused, const void *hash, size_t hash_len, const br_ec_public_key *k, const void *signature,
                            size_t n) {
    tls_key_t key = curve_key(k);
    return key_signed_ecdsa(&key, hash, hash_len, signature, n);
}

// ---- For our handshake --------------------------------------------------------------------------

void chain_begin(const char *name, tls_find_root_t find, tls_decide_t decide, uint32_t now) {
    x_start_chain(certificates_begin(find, decide, now), name);
}

void chain_certificate(uint32_t bytes) {
    x_start_cert(NULL, bytes);
}

void chain_bytes(const uint8_t *data, uint32_t n) {
    x_append(NULL, data, n);
}

void chain_certificate_end(void) {
    x_end_cert(NULL);
}

hs_fault_t chain_end(void) {
    return fault_of(x_end_chain(NULL));
}

tls_key_t chain_key(void) {
    unsigned usages;
    const br_x509_pkey *k = x_get_pkey(NULL, &usages);
    tls_key_t key = k->key_type == BR_KEYTYPE_EC ? curve_key(&k->key.ec)
                                                 : (tls_key_t){KEY_RSA, false, k->key.rsa.n, k->key.rsa.e, k->key.rsa.nlen, k->key.rsa.elen};
    key.signs = usages & BR_KEYTYPE_SIGN;
    return key;
}

const verdict_t *chain_verdict(void) {
    return &verdict;
}

// ---- Dates --------------------------------------------------------------------------------------

static int compare(uint32_t day, uint32_t second, uint32_t unix_time) {
    uint32_t d = unix_time / 86400 + 719528, s = unix_time % 86400;  // BearSSL counts days from the year 0
    return day != d ? (day > d ? 1 : -1) : second != s ? (second > s ? 1 : -1) : 0;
}

// BearSSL asks for each certificate
static int check_dates(void *unused, uint32_t from_day, uint32_t from_second, uint32_t to_day, uint32_t to_second) {
    if (compare(from_day, from_second, dates.now) > 0)
        dates.wrong = true;
    if (compare(to_day, to_second, dates.now) < 0)
        dates.wrong = true;
    if (compare(to_day, to_second, verdict.until) < 0)
        verdict.until = to_day < 719528 ? 0 : (to_day - 719528) * 86400 + to_second;
    return 0;
}

// ---- The whole check ----------------------------------------------------------------------------

const br_x509_class **certificates_begin(tls_find_root_t find, tls_decide_t decide, uint32_t now) {
    br_x509_minimal_init(&checker, &br_sha256_vtable, anchors, 0);
    dates.now = now;
    dates.wrong = false;
    br_x509_minimal_set_time_callback(&checker, NULL, check_dates);
    br_x509_minimal_set_minrsa(&checker, 256);
    br_x509_minimal_set_rsa(&checker, certificates_rsa);
    br_x509_minimal_set_ecdsa(&checker, NULL, certificates_ecdsa);
    for (int k = 0; k < 3; k++)
        br_x509_minimal_set_hash(&checker, br_sha256_ID + k, certificate_hashes[k]);
    look.vtable = &with_look_up;
    look.find = find;
    look.decide = decide;
    look.roots = look.certificates = 0;
    memset(&server, 0, sizeof server);
    memset(&verdict, 0, sizeof verdict);
    verdict.until = now + TLS_SESSION_S;
    return &look.vtable;
}

const verdict_t *certificates_verdict(void) {
    return chain_verdict();
}

bool verdict_holds(const verdict_t *v, tls_decide_t decide, uint32_t now) {
    if (now >= v->until)
        return false;
    return decide ? v->known && decide(v->key_hash, v->fault) : !v->fault;
}

bool same_peer(const tls_peer_t *a, const tls_peer_t *b) {
    return a->port == b->port && a->datagrams == b->datagrams && a->trust == b->trust && !strcmp(a->name, b->name);
}
