// SPDX-License-Identifier: MIT
#include "tls_client.h"
#include <string.h>
#include "ec.h"
#include "rsa.h"

br_x509_minimal_context tls_checker;
static br_x509_trust_anchor anchors[TLS_ROOTS];

// The issuer of each certificate that the server sends is looked up by the Pico, which has all the roots
static struct {
    const br_x509_class *vtable;
    tls_find_root_t find;
    tls_decide_t decide;
    br_ssl_engine_context *engine;
    uint32_t n, roots, certificates;
    bool asked;
    uint8_t head[600];  // the beginning of a certificate
    uint8_t names[TLS_ROOTS][256], keys[TLS_ROOTS][TLS_KEY_BYTES];
} look;

static struct {
    uint32_t now, until;  // Unix time. until: the session that this handshake makes may be used
    bool wrong;           // of one certificate. The check goes on all the same, to find other faults
} dates;

br_prng_seeder br_prng_seeder_system(const char **name) {
    if (name)
        *name = "none";
    return 0;
}

static int ec_rng(uint8_t *to, unsigned n) {  // only used in a handshake
    if (!look.engine)
        return 0;
    br_hmac_drbg_generate(&look.engine->rng, to, n);
    return 1;
}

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
    bool known;
    uint8_t hash[32];
    int fault;  // of our own check
} server;

static void hash(const void *data, uint32_t n, uint8_t to[32]) {
    br_sha256_context h;
    br_sha256_init(&h);
    br_sha256_update(&h, data, n);
    br_sha256_out(&h, to);
}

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
    hash(name, n, sum);
    for (uint32_t index = 0; look.roots < TLS_ROOTS; index++) {
        uint32_t r = look.roots, len = look.find(sum, index, look.keys[r]);
        if (!len || len > TLS_KEY_BYTES)
            break;
        memcpy(look.names[r], name, n);
        anchors[r].dn.data = look.names[r];
        anchors[r].dn.len = n;
        anchors[r].flags = BR_X509_TA_CA;
        if (public_key(&anchors[r].pkey, look.keys[r], len))
            tls_checker.trust_anchors_num = ++look.roots;
    }
}

static void x_start_chain(const br_x509_class **c, const char *name) {
    tls_checker.vtable->start_chain(&tls_checker.vtable, name);
}

static void x_start_cert(const br_x509_class **c, uint32_t len) {
    look.n = 0;
    look.asked = false;
    look.certificates++;
    tls_checker.vtable->start_cert(&tls_checker.vtable, len);
}

static void x_append(const br_x509_class **c, const unsigned char *b, size_t len) {
    if (!look.asked && look.n < sizeof look.head) {
        uint32_t k = len < sizeof look.head - look.n ? len : sizeof look.head - look.n;
        memcpy(look.head + look.n, b, k);
        look.n += k;
        look_up();
    }
    if (look.certificates == 1 && server.finder.place != FOUND && find_key(&server.finder, b, len)) {
        server.known = public_key(&server.key, server.finder.data, server.finder.bytes);
        hash(server.finder.data, server.finder.bytes, server.hash);
    }
    tls_checker.vtable->append(&tls_checker.vtable, b, len);
}

static void x_end_cert(const br_x509_class **c) {
    tls_checker.vtable->end_cert(&tls_checker.vtable);
}

static unsigned x_end_chain(const br_x509_class **c) {
    int fault = tls_checker.vtable->end_chain(&tls_checker.vtable);
    server.fault = fault ? fault : dates.wrong ? BR_ERR_X509_EXPIRED : 0;
    if (!look.decide || (!server.known && server.fault))
        return server.fault;
    if (!server.known)
        return BR_ERR_BAD_SIGNATURE;  // a kind of key that we cannot use. Without decide() that comes out later
    if (look.decide(server.hash, server.fault))
        return 0;
    return server.fault ? server.fault : BR_ERR_X509_NOT_TRUSTED;
}

static const br_x509_pkey *x_get_pkey(const br_x509_class *const *c, unsigned *usages) {
    const br_x509_pkey *key = tls_checker.vtable->get_pkey(&tls_checker.vtable, usages);
    if (!look.decide)
        return key;
    if (server.fault && usages)  // NULL when it only wants the key
        *usages = BR_KEYTYPE_SIGN;
    return &server.key;
}

static const br_x509_class with_look_up = {sizeof look, x_start_chain, x_start_cert, x_append,
                                           x_end_cert,  x_end_chain,   x_get_pkey};

// ---- Setup --------------------------------------------------------------------------------------

static const br_hash_class *const hashes[] = {&br_sha256_vtable, &br_sha384_vtable, &br_sha512_vtable};
static const uint8_t hash_ids[] = {br_sha256_ID, br_sha384_ID, br_sha512_ID};

void tls_client_setup(br_ssl_client_context *c, void *in, size_t in_bytes, void *out, size_t out_bytes) {
    static const uint16_t suites[] = {
        BR_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, BR_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        BR_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,       BR_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        BR_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,       BR_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384};
    br_ssl_engine_context *g = &c->eng;
    br_ssl_client_zero(c);
    br_ssl_engine_set_versions(g, BR_TLS12, BR_TLS12);
    br_ssl_engine_set_all_flags(g, BR_OPT_NO_RENEGOTIATION);  // the checker serves all connections
    br_ssl_engine_set_suites(g, suites, sizeof suites / sizeof suites[0]);
    br_ssl_engine_set_rsavrfy(g, rsa_verify);
    br_ssl_engine_set_ec(g, &ec_impl);
    br_ssl_engine_set_ecdsa(g, ec_verify);
    for (int k = 0; k < 3; k++)
        br_ssl_engine_set_hash(g, hash_ids[k], hashes[k]);
    br_ssl_engine_set_prf_sha256(g, br_tls12_sha256_prf);
    br_ssl_engine_set_prf_sha384(g, br_tls12_sha384_prf);
    br_ssl_engine_set_aes_ctr(g, &br_aes_big_ctr_vtable);
    br_ssl_engine_set_ghash(g, br_ghash_ctmul);
    br_ssl_engine_set_gcm(g, &br_sslrec_in_gcm_vtable, &br_sslrec_out_gcm_vtable);
    br_ssl_engine_set_chacha20(g, br_chacha20_ct_run);
    br_ssl_engine_set_poly1305(g, br_poly1305_ctmul_run);
    br_ssl_engine_set_chapol(g, &br_sslrec_in_chapol_vtable, &br_sslrec_out_chapol_vtable);
    br_ssl_engine_set_buffers_bidi(g, in, in_bytes, out, out_bytes);
    g->log_max_frag_len = 14;  // else it asks the server for records as small as ours, which are slow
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
    if (compare(to_day, to_second, dates.until) < 0)
        dates.until = (to_day - 719528) * 86400 + to_second;
    return 0;
}

static void begin_check(br_ssl_client_context *c, tls_find_root_t find, tls_decide_t decide, uint32_t now) {
    br_x509_minimal_init(&tls_checker, &br_sha256_vtable, anchors, 0);
    dates.now = now;
    dates.until = now + TLS_SESSION_S;
    dates.wrong = false;
    br_x509_minimal_set_time_callback(&tls_checker, NULL, check_dates);
    br_x509_minimal_set_minrsa(&tls_checker, 256);
    br_x509_minimal_set_rsa(&tls_checker, rsa_verify);
    br_x509_minimal_set_ecdsa(&tls_checker, &ec_impl, ec_verify);
    for (int k = 0; k < 3; k++)
        br_x509_minimal_set_hash(&tls_checker, hash_ids[k], hashes[k]);
    look.vtable = &with_look_up;
    look.find = find;
    look.decide = decide;
    look.engine = &c->eng;
    look.roots = look.certificates = 0;
    memset(&server, 0, sizeof server);
    uECC_set_rng(ec_rng);
    br_ssl_engine_set_x509(&c->eng, &look.vtable);
}

// ---- Sessions -----------------------------------------------------------------------------------

static struct {
    br_ssl_session_parameters p;
    tls_peer_t peer;
    uint32_t until;
    bool known;         // the next one
    uint8_t hash[32];   // of the server's key
    int fault;
} sessions[TLS_SESSIONS];
static uint32_t next_session;

static int find_session(const tls_peer_t *peer) {
    for (int k = 0; k < TLS_SESSIONS; k++) {
        const tls_peer_t *p = &sessions[k].peer;
        if (sessions[k].p.session_id_len && p->port == peer->port && p->trust == peer->trust &&
            !strcmp(p->name, peer->name))
            return k;
    }
    return -1;
}

static bool resume(br_ssl_client_context *c, const tls_peer_t *peer, tls_decide_t decide, uint32_t now) {
    int k = find_session(peer);
    if (k < 0 || now > sessions[k].until)
        return false;
    if (decide ? !sessions[k].known || !decide(sessions[k].hash, sessions[k].fault) : sessions[k].fault)
        return false;
    br_ssl_engine_set_session_parameters(&c->eng, &sessions[k].p);
    return true;
}

void tls_client_begin(br_ssl_client_context *c, const tls_peer_t *peer, tls_find_root_t find, tls_decide_t decide, uint32_t now) {
    begin_check(c, find, decide, now);
    br_ssl_client_reset(c, peer->name, resume(c, peer, decide, now));
}

void tls_client_remember(const br_ssl_client_context *c, const tls_peer_t *peer) {
    br_ssl_session_parameters p;
    br_ssl_engine_get_session_parameters(&c->eng, &p);
    int k = find_session(peer);
    if (k >= 0 && p.session_id_len == sessions[k].p.session_id_len &&
        !memcmp(p.session_id, sessions[k].p.session_id, p.session_id_len))
        return;  // went on with it, so it ends when it would have ended
    if (k < 0)
        k = next_session++ % TLS_SESSIONS;
    sessions[k].p = p;
    sessions[k].peer = *peer;
    sessions[k].until = dates.until;
    sessions[k].known = server.known;
    memcpy(sessions[k].hash, server.hash, sizeof server.hash);
    sessions[k].fault = server.fault;
}
