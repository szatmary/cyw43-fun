// SPDX-License-Identifier: MIT
#include "hs.h"
#include <string.h>
#include "chain.h"
#include "monocypher.h"
#include "wire.h"

enum {  // messages
    CLIENT_HELLO = 1,
    SERVER_HELLO = 2,
    ENCRYPTED_EXTENSIONS = 8,
    CERTIFICATE = 11,
    CERTIFICATE_REQUEST = 13,
    CERTIFICATE_VERIFY = 15,
    FINISHED = 20,
};

enum {  // extensions
    SERVER_NAME = 0,
    SUPPORTED_GROUPS = 10,
    SIGNATURE_ALGORITHMS = 13,
    RECORD_SIZE_LIMIT = 28,
    SUPPORTED_VERSIONS = 43,
    COOKIE = 44,
    SIGNATURE_ALGORITHMS_CERT = 50,
    KEY_SHARE = 51,
};

enum { WANTS_HELLO, WANTS_EXTENSIONS, WANTS_REQUEST_OR_CERTIFICATE, WANTS_CERTIFICATE, WANTS_VERIFY, WANTS_FINISHED };  // state

enum { TLS_1_2 = 0x0303, TLS_1_3 = 0x0304 };

static const uint16_t suites[] = {CHACHA20_POLY1305, AES_128_GCM, AES_256_GCM};
static const uint16_t groups[] = {X25519, P256};
// ECDSA with P-256 and P-384, RSA-PSS. In certificates PKCS #1 in place of PSS, which BearSSL does not know there
static const uint16_t signatures[] = {0x0403, 0x0503, 0x0804, 0x0805, 0x0806};
static const uint16_t signatures_cert[] = {0x0403, 0x0503, 0x0401, 0x0501, 0x0601};

#define COUNT(a) (sizeof(a) / sizeof *(a))

static void fail(hs_t *h, int alert, hs_error_t error) {
    if (!h->fault.alert)
        h->fault = (hs_fault_t){alert, error};
}

static bool knows(const uint16_t *list, uint32_t n, uint32_t value) {
    while (n--)
        if (list[n] == value)
            return true;
    return false;
}

static void send(hs_t *h, hs_level_t level, const uint8_t *message, uint32_t n) {
    transcript_add(&h->transcript, message, n);
    h->setup.carrier->send(h->setup.to, level, message, n);
}

// ---- ClientHello --------------------------------------------------------------------------------

static void put_numbers(writer_t *w, const uint16_t *list, uint32_t n) {
    put_number(w, 2 * n, 2);
    for (uint32_t i = 0; i < n; i++)
        put_number(w, list[i], 2);
}

static uint8_t *extension(writer_t *w, uint32_t type) {
    put_number(w, type, 2);
    return put_begin(w, 2);
}

static void put_extensions(const hs_t *h, writer_t *w, const uint8_t *public, const uint8_t *cookie, uint32_t cookie_bytes) {
    uint8_t *e = extension(w, SERVER_NAME), *list = put_begin(w, 2);
    put_number(w, 0, 1);  // host_name
    put_number(w, strlen(h->setup.name), 2);
    put_bytes(w, h->setup.name, strlen(h->setup.name));
    put_end(w, list, 2);
    put_end(w, e, 2);

    e = extension(w, SUPPORTED_GROUPS);
    put_numbers(w, groups, COUNT(groups));
    put_end(w, e, 2);
    e = extension(w, SIGNATURE_ALGORITHMS);
    put_numbers(w, signatures, COUNT(signatures));
    put_end(w, e, 2);
    e = extension(w, SIGNATURE_ALGORITHMS_CERT);
    put_numbers(w, signatures_cert, COUNT(signatures_cert));
    put_end(w, e, 2);

    e = extension(w, SUPPORTED_VERSIONS);
    put_number(w, 2, 1);
    put_number(w, TLS_1_3, 2);
    put_end(w, e, 2);

    e = extension(w, KEY_SHARE);
    list = put_begin(w, 2);
    put_number(w, h->group, 2);
    put_number(w, curve_public_bytes(h->group), 2);
    put_bytes(w, public, curve_public_bytes(h->group));
    put_end(w, list, 2);
    put_end(w, e, 2);

    if (h->setup.record_max) {
        e = extension(w, RECORD_SIZE_LIMIT);
        put_number(w, h->setup.record_max, 2);
        put_end(w, e, 2);
    }
    if (cookie_bytes) {
        e = extension(w, COOKIE);
        put_number(w, cookie_bytes, 2);
        put_bytes(w, cookie, cookie_bytes);
        put_end(w, e, 2);
    }
}

static void send_hello(hs_t *h, const uint8_t *public, const uint8_t *cookie, uint32_t cookie_bytes) {
    uint8_t hello[HS_HELLO_MAX];
    writer_t w = {hello, hello + sizeof hello, false};
    put_number(&w, CLIENT_HELLO, 1);
    uint8_t *message = put_begin(&w, 3);
    put_number(&w, TLS_1_2, 2);
    put_bytes(&w, h->random, sizeof h->random);
    put_number(&w, h->setup.session_id ? sizeof h->session : 0, 1);
    put_bytes(&w, h->session, h->setup.session_id ? sizeof h->session : 0);
    put_numbers(&w, suites, COUNT(suites));
    put_number(&w, 0x0100, 2);  // no compression
    uint8_t *extensions = put_begin(&w, 2);
    put_extensions(h, &w, public, cookie, cookie_bytes);
    put_end(&w, extensions, 2);
    put_end(&w, message, 3);
    if (w.full)
        fail(h, INTERNAL_ERROR, HS_PROTOCOL);  // the cookie is too long
    else
        send(h, HS_PLAIN, hello, w.at - hello);
}

// A new pair of keys for h->group
static bool make_keys(hs_t *h, uint8_t public[PUBLIC_MAX]) {
    if (curve_pair(h->group, h->secret, public))
        return true;
    fail(h, INTERNAL_ERROR, HS_RANDOM);
    return false;
}

void hs_start(hs_t *h, const hs_setup_t *setup) {
    uint8_t public[PUBLIC_MAX];
    memset(h, 0, sizeof *h);
    h->setup = *setup;
    h->group = groups[0];
    transcript_start(&h->transcript);
    chain_begin(setup->name, setup->find_root, setup->now);
    curve_random(setup->random);
    if (!setup->random(h->random, sizeof h->random) || !setup->random(h->session, sizeof h->session))
        fail(h, INTERNAL_ERROR, HS_RANDOM);
    else if (make_keys(h, public))
        send_hello(h, public, NULL, 0);
}

// ---- ServerHello and HelloRetryRequest ----------------------------------------------------------

// An extension that has no place in this message: did we ask for it at all?
static void wrong_extension(hs_t *h, uint32_t type) {
    static const uint16_t sent[] = {SERVER_NAME, SUPPORTED_GROUPS, SIGNATURE_ALGORITHMS, SIGNATURE_ALGORITHMS_CERT,
                                    SUPPORTED_VERSIONS, KEY_SHARE};
    bool asked = knows(sent, COUNT(sent), type) || (type == RECORD_SIZE_LIMIT && h->setup.record_max);
    fail(h, asked ? ILLEGAL_PARAMETER : UNSUPPORTED_EXTENSION, HS_PROTOCOL);
}

// Each message may have an extension only once. 0 = the list is good, else the alert
static int list_fault(reader_t list) {
    bool twice = false;
    while (read_left(&list)) {
        uint32_t type = read_number(&list, 2);
        read_list(&list, 2);
        for (reader_t rest = list; read_left(&rest); read_list(&rest, 2))
            twice |= read_number(&rest, 2) == type;
    }
    return list.bad ? DECODE_ERROR : twice ? ILLEGAL_PARAMETER : 0;
}

static reader_t find_extension(reader_t list, uint32_t type, bool *found) {
    *found = false;
    while (read_left(&list)) {
        uint32_t t = read_number(&list, 2);
        reader_t body = read_list(&list, 2);
        if (t == type) {
            *found = true;
            return body;
        }
    }
    return (reader_t){.bad = true};
}

static void check_version(hs_t *h, reader_t extensions, const uint8_t *random) {
    bool found;
    reader_t version = find_extension(extensions, SUPPORTED_VERSIONS, &found);
    uint32_t chosen = read_number(&version, 2);
    if (found) {
        if (!read_all(&version))
            fail(h, DECODE_ERROR, HS_PROTOCOL);
        else if (chosen != TLS_1_3)
            fail(h, ILLEGAL_PARAMETER, HS_PROTOCOL);
        return;
    }
    // TLS 1.2 or less, which we do not speak. If the server could do better, somebody has changed our message
    bool forged = !memcmp(random + 24, "DOWNGRD", 7) && random[31] < 2;
    fail(h, forged ? ILLEGAL_PARAMETER : PROTOCOL_VERSION, HS_PROTOCOL);
}

static void use_secrets(hs_t *h, const uint8_t *shared) {
    schedule_start(&h->schedule, suite_hash(h->suite), NULL);
    schedule_next(&h->schedule, shared, 32);
    schedule_derive(&h->schedule, "c hs traffic", &h->transcript, h->ours);
    schedule_derive(&h->schedule, "s hs traffic", &h->transcript, h->theirs);
    h->level = HS_HANDSHAKE;
    h->setup.carrier->secret(h->setup.to, HS_HANDSHAKE, false, h->suite, h->theirs);
    h->setup.carrier->secret(h->setup.to, HS_HANDSHAKE, true, h->suite, h->ours);
}

static void take_retry(hs_t *h, reader_t extensions) {
    reader_t cookie = {0};
    uint32_t group = h->group;
    while (read_left(&extensions)) {
        uint32_t type = read_number(&extensions, 2);
        reader_t body = read_list(&extensions, 2);
        if (type == KEY_SHARE) {
            group = read_number(&body, 2);
            if (read_all(&body) && (group == h->group || !knows(groups, COUNT(groups), group)))
                fail(h, ILLEGAL_PARAMETER, HS_PROTOCOL);
        } else if (type == COOKIE) {
            cookie = read_list(&body, 2);
            body.bad |= !read_left(&cookie);
        } else if (type == SUPPORTED_VERSIONS)
            continue;
        else
            return wrong_extension(h, type);
        if (!read_all(&body))
            return fail(h, DECODE_ERROR, HS_PROTOCOL);
    }
    if (group == h->group && !read_left(&cookie))  // it would change nothing
        fail(h, ILLEGAL_PARAMETER, HS_PROTOCOL);
    if (h->fault.alert)
        return;
    transcript_retry(&h->transcript);
    transcript_add(&h->transcript, h->message, h->size);
    h->retried = true;
    // With a cookie alone the key could stay. A new one costs time, but this is rare, and then there is one way
    h->group = group;
    uint8_t public[PUBLIC_MAX];
    if (make_keys(h, public))
        send_hello(h, public, cookie.at, read_left(&cookie));
}

static void take_share(hs_t *h, reader_t extensions) {
    bool found;
    reader_t share = find_extension(extensions, KEY_SHARE, &found);
    uint32_t group = read_number(&share, 2);
    reader_t key = read_list(&share, 2);
    while (read_left(&extensions)) {
        uint32_t type = read_number(&extensions, 2);
        read_list(&extensions, 2);
        if (type != KEY_SHARE && type != SUPPORTED_VERSIONS)
            return wrong_extension(h, type);
    }
    if (!read_all(&share))
        return fail(h, found ? DECODE_ERROR : MISSING_EXTENSION, HS_PROTOCOL);
    uint8_t shared[32];
    if (group != h->group || !curve_shared(group, h->secret, key.at, read_left(&key), shared))
        return fail(h, ILLEGAL_PARAMETER, HS_PROTOCOL);
    crypto_wipe(h->secret, sizeof h->secret);
    transcript_add(&h->transcript, h->message, h->size);
    use_secrets(h, shared);
    crypto_wipe(shared, sizeof shared);
    h->state = WANTS_EXTENSIONS;
}

static void take_hello(hs_t *h, reader_t r) {
    static const uint8_t retry[32] = {0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
                                      0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c};
    uint32_t version = read_number(&r, 2);
    const uint8_t *random = read_bytes(&r, 32);
    reader_t session = read_list(&r, 1);
    uint32_t suite = read_number(&r, 2), compression = read_number(&r, 1);
    reader_t extensions = {0};
    if (read_left(&r))  // those of TLS 1.2 may have none
        extensions = read_list(&r, 2);
    int alert = read_all(&r) ? list_fault(extensions) : DECODE_ERROR;
    if (alert)
        return fail(h, alert, HS_PROTOCOL);
    check_version(h, extensions, random);
    bool again = !memcmp(random, retry, sizeof retry);
    uint32_t sent = h->setup.session_id ? sizeof h->session : 0;
    if (version != TLS_1_2 || compression || read_left(&session) != sent || (sent && memcmp(session.at, h->session, sent)) ||
        !knows(suites, COUNT(suites), suite) || (h->retried && suite != h->suite))
        fail(h, ILLEGAL_PARAMETER, HS_PROTOCOL);
    if (again && h->retried)
        fail(h, UNEXPECTED_MESSAGE, HS_PROTOCOL);
    if (h->fault.alert)
        return;
    h->suite = suite;
    transcript_choose(&h->transcript, suite_hash(suite));
    if (again)
        take_retry(h, extensions);
    else
        take_share(h, extensions);
}

// ---- What comes encrypted -----------------------------------------------------------------------

static void take_extensions(hs_t *h, reader_t r) {
    reader_t list = read_list(&r, 2);
    int alert = read_all(&r) ? list_fault(list) : DECODE_ERROR;
    if (alert)
        return fail(h, alert, HS_PROTOCOL);
    while (read_left(&list)) {
        uint32_t type = read_number(&list, 2);
        reader_t body = read_list(&list, 2);
        if (type == RECORD_SIZE_LIMIT && h->setup.record_max) {
            h->record_max = read_number(&body, 2);
            if (read_all(&body) && h->record_max < 64)
                fail(h, ILLEGAL_PARAMETER, HS_PROTOCOL);
        } else if (type == SUPPORTED_GROUPS)  // what it would like next time
            body.at = body.end;
        else if (type != SERVER_NAME)
            return wrong_extension(h, type);
        if (!read_all(&body))
            fail(h, DECODE_ERROR, HS_PROTOCOL);
    }
    h->state = WANTS_REQUEST_OR_CERTIFICATE;
}

static void take_request(hs_t *h, reader_t r) {  // we have no certificate, and say so later
    uint32_t context = read_number(&r, 1);
    reader_t list = read_list(&r, 2);
    int alert = read_all(&r) ? list_fault(list) : DECODE_ERROR;
    bool found;
    find_extension(list, SIGNATURE_ALGORITHMS, &found);
    if (context || alert)
        return fail(h, context ? ILLEGAL_PARAMETER : alert, HS_PROTOCOL);
    if (!found)
        return fail(h, MISSING_EXTENSION, HS_PROTOCOL);
    h->wants_certificate = true;
    h->state = WANTS_CERTIFICATE;
}

static void take_verify(hs_t *h, reader_t r) {
    uint32_t scheme = read_number(&r, 2);
    reader_t signature = read_list(&r, 2);
    if (!read_all(&r))
        return fail(h, DECODE_ERROR, HS_PROTOCOL);
    hs_fault_t fault = chain_signature(scheme, &h->transcript, signature.at, read_left(&signature));
    if (fault.alert)
        fail(h, fault.alert, fault.error);
    h->state = WANTS_FINISHED;
}

static void finish(hs_t *h, later_t *l) {
    const br_hash_class *hash = suite_hash(h->suite);
    *l = (later_t){.carrier = h->setup.carrier, .to = h->setup.to, .suite = h->suite};
    schedule_next(&h->schedule, NULL, 0);
    schedule_derive(&h->schedule, "c ap traffic", &h->transcript, l->ours);
    schedule_derive(&h->schedule, "s ap traffic", &h->transcript, l->theirs);
    if (h->wants_certificate) {
        static const uint8_t none[] = {CERTIFICATE, 0, 0, 4, 0, 0, 0, 0};
        send(h, HS_HANDSHAKE, none, sizeof none);
    }
    uint8_t finished[4 + HASH_MAX] = {FINISHED, 0, 0, hash_bytes(hash)};
    finished_mac(hash, h->ours, &h->transcript, finished + 4);
    send(h, HS_HANDSHAKE, finished, 4 + hash_bytes(hash));
    h->level = HS_APPLICATION;
    h->setup.carrier->secret(h->setup.to, HS_APPLICATION, false, h->suite, l->theirs);
    h->setup.carrier->secret(h->setup.to, HS_APPLICATION, true, h->suite, l->ours);
    h->done = true;
}

static void take_finished(hs_t *h, reader_t r, later_t *l) {
    uint8_t mac[HASH_MAX];
    uint32_t n = hash_bytes(suite_hash(h->suite)), different = 0;
    const uint8_t *theirs = read_bytes(&r, n);
    if (!read_all(&r))
        return fail(h, DECODE_ERROR, HS_PROTOCOL);
    finished_mac(suite_hash(h->suite), h->theirs, &h->transcript, mac);
    for (uint32_t i = 0; i < n; i++)  // the time must not tell where
        different |= mac[i] ^ theirs[i];
    if (different)
        return fail(h, DECRYPT_ERROR, HS_DAMAGED);
    transcript_add(&h->transcript, h->message, h->size);
    finish(h, l);
}

// ---- Certificate --------------------------------------------------------------------------------
// It goes to the check as it comes, as it can be longer than the memory that we have

enum { LIST_HEAD, ENTRY_HEAD, ENTRY, ENTRY_EXTENSIONS };  // chain.part

static bool collect(hs_t *h, const uint8_t **data, uint32_t *n, uint32_t size) {  // true = all of these bytes are in h->message
    uint32_t part = *n < size - h->have ? *n : size - h->have;
    memcpy(h->message + h->have, *data, part);
    h->have += part;
    *data += part;
    *n -= part;
    if (h->have < size)
        return false;
    h->have = 0;
    return true;
}

static void chain_take(hs_t *h, const uint8_t *data, uint32_t n) {
    uint32_t context, size;
    while (n && !h->fault.alert) {
        reader_t r = {h->message, h->message + 4, false};
        switch (h->chain.part) {
        case LIST_HEAD:
            if (!collect(h, &data, &n, 4))
                return;
            context = read_number(&r, 1);
            size = read_number(&r, 3);
            if (context)
                return fail(h, ILLEGAL_PARAMETER, HS_PROTOCOL);
            if (!size || size != h->chain.left + n)
                return fail(h, DECODE_ERROR, HS_PROTOCOL);
            h->chain.part = ENTRY_HEAD;
            break;
        case ENTRY_HEAD:
            if (!collect(h, &data, &n, 3))
                return;
            size = h->chain.certificate = read_number(&r, 3);
            if (!size || size + 2 > h->chain.left + n)
                return fail(h, DECODE_ERROR, HS_PROTOCOL);
            chain_certificate(size);
            h->chain.part = ENTRY;
            break;
        case ENTRY:
            size = n < h->chain.certificate ? n : h->chain.certificate;
            chain_bytes(data, size);
            data += size;
            n -= size;
            h->chain.certificate -= size;
            if (h->chain.certificate)
                return;
            chain_certificate_end();
            h->chain.part = ENTRY_EXTENSIONS;
            break;
        case ENTRY_EXTENSIONS:
            if (!collect(h, &data, &n, 2))
                return;
            if (read_number(&r, 2))  // we have asked for none
                return fail(h, UNSUPPORTED_EXTENSION, HS_PROTOCOL);
            h->chain.part = ENTRY_HEAD;
            break;
        }
    }
}

static void take_certificate(hs_t *h, const uint8_t *data, uint32_t n) {
    h->chain.left -= n;
    transcript_add(&h->transcript, data, n);
    chain_take(h, data, n);
    if (h->chain.left || h->fault.alert)
        return;
    if (h->chain.part != ENTRY_HEAD || h->have)
        return fail(h, DECODE_ERROR, HS_PROTOCOL);
    hs_fault_t fault = chain_end();
    if (fault.alert)
        fail(h, fault.alert, fault.error);
    h->state = WANTS_VERIFY;
}

// ---- Messages -----------------------------------------------------------------------------------

static bool expected(const hs_t *h, uint8_t type) {
    switch (h->state) {
    case WANTS_HELLO: return type == SERVER_HELLO;
    case WANTS_EXTENSIONS: return type == ENCRYPTED_EXTENSIONS;
    case WANTS_REQUEST_OR_CERTIFICATE: return type == CERTIFICATE_REQUEST || type == CERTIFICATE;
    case WANTS_CERTIFICATE: return type == CERTIFICATE;
    case WANTS_VERIFY: return type == CERTIFICATE_VERIFY;
    default: return type == FINISHED;
    }
}

static void take_head(hs_t *h) {
    reader_t r = {h->message + 1, h->message + 4, false};
    uint32_t size = read_number(&r, 3);
    h->size = 4 + size;
    if (!expected(h, h->message[0]))
        fail(h, UNEXPECTED_MESSAGE, HS_PROTOCOL);
    else if (h->message[0] == CERTIFICATE) {
        transcript_add(&h->transcript, h->message, 4);
        h->chain.left = size;
        h->have = 0;
        if (size < 4)
            fail(h, DECODE_ERROR, HS_PROTOCOL);
    } else if (h->size > sizeof h->message)
        fail(h, INTERNAL_ERROR, HS_PROTOCOL);
}

static void take_message(hs_t *h, later_t *l) {
    reader_t r = {h->message + 4, h->message + h->size, false};
    uint8_t type = h->message[0];
    h->have = 0;
    switch (type) {
    case SERVER_HELLO: take_hello(h, r); return;     // these two add themselves to the transcript
    case FINISHED: take_finished(h, r, l); return;
    case ENCRYPTED_EXTENSIONS: take_extensions(h, r); break;
    case CERTIFICATE_REQUEST: take_request(h, r); break;
    case CERTIFICATE_VERIFY: take_verify(h, r); break;
    }
    transcript_add(&h->transcript, h->message, h->size);
}

void hs_take(hs_t *h, later_t *l, hs_level_t level, const uint8_t *data, uint32_t n) {
    while (n && !h->fault.alert) {
        if (level != h->level || h->done)  // also the rest of a record after the message that ends its keys
            return fail(h, UNEXPECTED_MESSAGE, HS_PROTOCOL);
        uint32_t part;
        if (h->chain.left) {
            part = n < h->chain.left ? n : h->chain.left;
            take_certificate(h, data, part);
        } else {
            uint32_t all = h->have < 4 ? 4 : h->size;
            part = n < all - h->have ? n : all - h->have;
            memcpy(h->message + h->have, data, part);
            h->have += part;
            if (h->have == all && all == 4)
                take_head(h);
            if (!h->fault.alert && h->have >= 4 && h->have == h->size)
                take_message(h, l);
        }
        data += part;
        n -= part;
    }
}

void hs_wipe(hs_t *h) {
    crypto_wipe(h, sizeof *h);
}
