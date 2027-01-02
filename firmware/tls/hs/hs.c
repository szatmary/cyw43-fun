// SPDX-License-Identifier: MIT
#include "hs.h"
#include <string.h>
#include "chain.h"
#include "common.h"
#include "monocypher.h"
#include "wire.h"

enum { WANTS_HELLO, WANTS_EXTENSIONS, WANTS_REQUEST_OR_CERTIFICATE, WANTS_CERTIFICATE, WANTS_VERIFY, WANTS_FINISHED };  // state

// DTLS 1.3 is this handshake with other numbers for the versions, other labels for the secrets, and a place for the cookie
// of older versions that stays empty (RFC 9147, 5). What else it needs is the carrier's
static bool datagrams(const hs_t *h) {
    return h->setup.peer->datagrams;
}

static uint32_t old_version(const hs_t *h) {  // in the place where TLS 1.2 had it
    return datagrams(h) ? DTLS_1_2 : TLS_1_2;
}

static uint32_t this_version(const hs_t *h) {
    return datagrams(h) ? DTLS_1_3 : TLS_1_3;
}

// ECDSA with P-256 and P-384, RSA-PSS. In certificates PKCS #1 in place of PSS, which BearSSL does not know there
static const uint16_t signatures[] = {0x0403, 0x0503, 0x0804, 0x0805, 0x0806};
static const uint16_t signatures_cert[] = {0x0403, 0x0503, 0x0401, 0x0501, 0x0601};

static void fail(hs_t *h, int alert, hs_error_t error) {
    if (!h->fault.alert)
        h->fault = (hs_fault_t){alert, error};
}

static void send(hs_t *h, hs_level_t level, const uint8_t *message, uint32_t n) {
    transcript_add(&h->transcript, message, n);
    h->setup.carrier->send(h->setup.to, level, message, n);
}

// ---- ClientHello --------------------------------------------------------------------------------

static void put_extensions(const hs_t *h, writer_t *w, const uint8_t *public, const uint8_t *cookie, uint32_t cookie_bytes) {
    uint8_t *e = extension(w, SERVER_NAME), *list = put_begin(w, 2);
    put_number(w, 0, 1);  // host_name
    put_number(w, strlen(h->setup.peer->name), 2);
    put_bytes(w, h->setup.peer->name, strlen(h->setup.peer->name));
    put_end(w, list, 2);
    put_end(w, e, 2);

    e = extension(w, SUPPORTED_GROUPS);
    put_numbers(w, hs_groups, HS_GROUPS);
    put_end(w, e, 2);
    e = extension(w, SIGNATURE_ALGORITHMS);
    put_numbers(w, signatures, COUNT(signatures));
    put_end(w, e, 2);
    e = extension(w, SIGNATURE_ALGORITHMS_CERT);
    put_numbers(w, signatures_cert, COUNT(signatures_cert));
    put_end(w, e, 2);

    e = extension(w, SUPPORTED_VERSIONS);
    put_number(w, 2, 1);
    put_number(w, this_version(h), 2);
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

    e = extension(w, PSK_MODES);
    put_number(w, 0x0101, 2);  // a list of one: with a new key exchange
    put_end(w, e, 2);
    if (h->offers) {  // the last one
        uint32_t size = suite_hash(h->ticket.suite);
        e = extension(w, PRE_SHARED_KEY);
        list = put_begin(w, 2);
        put_number(w, h->ticket.bytes, 2);
        put_bytes(w, h->ticket.data, h->ticket.bytes);
        put_number(w, (h->setup.now - h->ticket.made) * 1000 + h->ticket.add, 4);
        put_end(w, list, 2);
        put_number(w, 1 + size, 2);
        put_number(w, size, 1);
        put_space(w, size);  // for sign_hello()
        put_end(w, e, 2);
    }
}

// Proves that we have the secret of the ticket, with a MAC over all of the message before the list with this MAC
static void sign_hello(hs_t *h, uint32_t n) {
    hash_t hash = suite_hash(h->ticket.suite);
    uint32_t size = hash;
    uint8_t key[HASH_MAX], mac[HASH_MAX];
    transcript_t t;
    schedule_t s;
    transcript_start(&t);  // of nothing
    transcript_choose(&t, hash);
    schedule_start(&s, hash, datagrams(h), h->ticket.psk);
    schedule_derive(&s, "res binder", &t, key);
    t = h->transcript;
    transcript_add(&t, h->hello, n - size - 3);
    transcript_choose(&t, hash);
    finished_mac(hash, datagrams(h), key, &t, mac);
    memcpy(h->hello + n - size, mac, size);
    crypto_wipe(&s, sizeof s);
    crypto_wipe(key, sizeof key);
}

static void send_hello(hs_t *h, const uint8_t *public, const uint8_t *cookie, uint32_t cookie_bytes) {
    writer_t w = {h->hello, h->hello + sizeof h->hello, false};
    put_number(&w, CLIENT_HELLO, 1);
    uint8_t *message = put_begin(&w, 3);
    put_number(&w, old_version(h), 2);
    put_bytes(&w, h->random, sizeof h->random);
    put_number(&w, h->setup.session_id ? sizeof h->session : 0, 1);
    put_bytes(&w, h->session, h->setup.session_id ? sizeof h->session : 0);
    if (datagrams(h))
        put_number(&w, 0, 1);  // no cookie here
    put_numbers(&w, hs_suites, HS_SUITES);
    put_number(&w, 0x0100, 2);  // no compression
    uint8_t *extensions = put_begin(&w, 2);
    put_extensions(h, &w, public, cookie, cookie_bytes);
    put_end(&w, extensions, 2);
    put_end(&w, message, 3);
    if (w.full)
        fail(h, INTERNAL_ERROR, HS_PROTOCOL);  // the cookie is too long
    else {
        if (h->offers)
            sign_hello(h, w.at - h->hello);
        send(h, HS_PLAIN, h->hello, w.at - h->hello);
    }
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
    h->group = hs_groups[0];
    transcript_start(&h->transcript);
    chain_begin(setup->peer->name, setup->find_root, setup->decide, setup->now);
    curve_random(setup->random);
    h->offers = session_take(setup->peer, setup->decide, setup->now, &h->ticket);
    if (!setup->random(h->random, sizeof h->random) || !setup->random(h->session, sizeof h->session))
        fail(h, INTERNAL_ERROR, HS_RANDOM);
    else if (make_keys(h, public))
        send_hello(h, public, NULL, 0);
}

// ---- ServerHello and HelloRetryRequest ----------------------------------------------------------

// An extension that has no place in this message: did we ask for it at all?
static void wrong_extension(hs_t *h, uint32_t type) {
    static const uint16_t sent[] = {SERVER_NAME, SUPPORTED_GROUPS, SIGNATURE_ALGORITHMS, SIGNATURE_ALGORITHMS_CERT,
                                    SUPPORTED_VERSIONS, KEY_SHARE, PSK_MODES};
    bool asked = knows(sent, COUNT(sent), type) || (type == RECORD_SIZE_LIMIT && h->setup.record_max) ||
                 (type == PRE_SHARED_KEY && h->offers);
    fail(h, asked ? ILLEGAL_PARAMETER : UNSUPPORTED_EXTENSION, HS_PROTOCOL);
}

static void check_version(hs_t *h, reader_t extensions, const uint8_t *random) {
    bool found;
    reader_t version = find_extension(extensions, SUPPORTED_VERSIONS, &found);
    uint32_t chosen = read_number(&version, 2);
    if (found) {
        if (!read_all(&version))
            fail(h, DECODE_ERROR, HS_PROTOCOL);
        else if (chosen != this_version(h))
            fail(h, ILLEGAL_PARAMETER, HS_PROTOCOL);
        return;
    }
    // TLS 1.2 or less, which we do not speak. If the server could do better, somebody has changed our message
    bool forged = !memcmp(random + 24, "DOWNGRD", 7) && random[31] < 2;
    fail(h, forged ? ILLEGAL_PARAMETER : PROTOCOL_VERSION, HS_PROTOCOL);
}

static void use_secrets(hs_t *h, const uint8_t *shared) {
    schedule_start(&h->schedule, suite_hash(h->suite), datagrams(h), h->resumed ? h->ticket.psk : NULL);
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
            if (read_all(&body) && (group == h->group || !knows(hs_groups, HS_GROUPS, group)))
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
    transcript_add(&h->transcript, h->frame.message, h->frame.size);
    h->retried = true;
    h->offers &= suite_hash(h->ticket.suite) == suite_hash(h->suite);  // else the ticket is of no use any more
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
        reader_t body = read_list(&extensions, 2);
        if (type == PRE_SHARED_KEY && h->offers) {
            uint32_t chosen = read_number(&body, 2);
            if (!read_all(&body))
                return fail(h, DECODE_ERROR, HS_PROTOCOL);
            if (chosen || suite_hash(h->suite) != suite_hash(h->ticket.suite))  // we have offered one
                return fail(h, ILLEGAL_PARAMETER, HS_PROTOCOL);
            h->resumed = true;
        } else if (type != KEY_SHARE && type != SUPPORTED_VERSIONS)
            return wrong_extension(h, type);
    }
    if (!read_all(&share))
        return fail(h, found ? DECODE_ERROR : MISSING_EXTENSION, HS_PROTOCOL);
    uint8_t shared[32];
    if (group != h->group || !curve_shared(group, h->secret, key.at, read_left(&key), shared))
        return fail(h, ILLEGAL_PARAMETER, HS_PROTOCOL);
    crypto_wipe(h->secret, sizeof h->secret);
    transcript_add(&h->transcript, h->frame.message, h->frame.size);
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
    if (version != old_version(h) || compression || read_left(&session) != sent || (sent && memcmp(session.at, h->session, sent)) ||
        !knows(hs_suites, HS_SUITES, suite) || (h->retried && suite != h->suite))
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
    h->state = h->resumed ? WANTS_FINISHED : WANTS_REQUEST_OR_CERTIFICATE;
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
    hash_t hash = suite_hash(h->suite);
    *l = (later_t){.carrier = h->setup.carrier, .to = h->setup.to, .suite = h->suite, .datagrams = datagrams(h)};
    schedule_next(&h->schedule, NULL, 0);
    schedule_derive(&h->schedule, "c ap traffic", &h->transcript, l->ours);
    schedule_derive(&h->schedule, "s ap traffic", &h->transcript, l->theirs);
    if (h->wants_certificate) {
        static const uint8_t none[] = {CERTIFICATE, 0, 0, 4, 0, 0, 0, 0};
        send(h, HS_HANDSHAKE, none, sizeof none);
    }
    uint8_t finished[4 + HASH_MAX] = {FINISHED, 0, 0, hash};
    finished_mac(hash, datagrams(h), h->ours, &h->transcript, finished + 4);
    send(h, HS_HANDSHAKE, finished, 4 + hash);
    uint8_t resumption[HASH_MAX];
    schedule_derive(&h->schedule, "res master", &h->transcript, resumption);
    l->session = session_begin(h->setup.peer, h->suite, resumption, h->resumed ? &h->ticket.verdict : chain_verdict());
    crypto_wipe(resumption, sizeof resumption);
    h->level = HS_APPLICATION;
    h->setup.carrier->secret(h->setup.to, HS_APPLICATION, false, h->suite, l->theirs);
    h->setup.carrier->secret(h->setup.to, HS_APPLICATION, true, h->suite, l->ours);
    h->done = true;
}

static void take_finished(hs_t *h, reader_t r, later_t *l) {
    uint8_t mac[HASH_MAX];
    uint32_t n = suite_hash(h->suite);
    const uint8_t *theirs = read_bytes(&r, n);
    if (!read_all(&r))
        return fail(h, DECODE_ERROR, HS_PROTOCOL);
    finished_mac(suite_hash(h->suite), datagrams(h), h->theirs, &h->transcript, mac);
    if (!same_bytes(mac, theirs, n))
        return fail(h, DECRYPT_ERROR, HS_DAMAGED);
    transcript_add(&h->transcript, h->frame.message, h->frame.size);
    finish(h, l);
}

// ---- Certificate and CertificateRequest ---------------------------------------------------------
// They are used as they come, as they can be longer than the memory that we have

enum { LIST_HEAD, ITEM_HEAD, ITEM, ITEM_END };  // stream.part

// A certificate goes to the check. Of a request we only want to know that it is well formed, as we have no certificate
static void stream_take(hs_t *h, const uint8_t *data, uint32_t n) {
    bool request = h->stream.type == CERTIFICATE_REQUEST;
    uint32_t context, size, type;
    reader_t r;
    while (n && !h->fault.alert) {
        switch (h->stream.part) {
        case LIST_HEAD:
            if (!frame_collect(&h->frame, &data, &n, request ? 3 : 4, &r))
                return;
            context = read_number(&r, 1);
            size = read_number(&r, request ? 2 : 3);
            if (context)
                return fail(h, ILLEGAL_PARAMETER, HS_PROTOCOL);
            if (size != h->stream.left + n || (!size && !request))
                return fail(h, DECODE_ERROR, HS_PROTOCOL);
            h->stream.part = ITEM_HEAD;
            break;
        case ITEM_HEAD:
            if (!frame_collect(&h->frame, &data, &n, request ? 4 : 3, &r))
                return;
            type = request ? read_number(&r, 2) : 0;
            size = h->stream.item = read_number(&r, request ? 2 : 3);
            if (request ? size > h->stream.left + n : !size || size + 2 > h->stream.left + n)
                return fail(h, DECODE_ERROR, HS_PROTOCOL);
            if (!request)
                chain_certificate(size);
            else if (type == SIGNATURE_ALGORITHMS) {
                if (h->stream.found)
                    return fail(h, ILLEGAL_PARAMETER, HS_PROTOCOL);
                h->stream.found = true;
            }
            h->stream.part = size ? ITEM : ITEM_HEAD;
            break;
        case ITEM:
            size = n < h->stream.item ? n : h->stream.item;
            if (!request)
                chain_bytes(data, size);
            data += size;
            n -= size;
            h->stream.item -= size;
            if (h->stream.item)
                return;
            if (!request)
                chain_certificate_end();
            h->stream.part = request ? ITEM_HEAD : ITEM_END;
            break;
        case ITEM_END:  // extensions of a certificate
            if (!frame_collect(&h->frame, &data, &n, 2, &r))
                return;
            if (read_number(&r, 2))  // we have asked for none
                return fail(h, UNSUPPORTED_EXTENSION, HS_PROTOCOL);
            h->stream.part = ITEM_HEAD;
            break;
        }
    }
}

static void take_stream(hs_t *h, const uint8_t *data, uint32_t n) {  // some bytes of the message
    h->stream.left -= n;
    transcript_add(&h->transcript, data, n);
    stream_take(h, data, n);
    if (h->stream.left || h->fault.alert)
        return;
    if (h->stream.part != ITEM_HEAD || h->frame.have)
        return fail(h, DECODE_ERROR, HS_PROTOCOL);
    if (h->stream.type == CERTIFICATE_REQUEST) {
        if (!h->stream.found)
            fail(h, MISSING_EXTENSION, HS_PROTOCOL);
        h->wants_certificate = true;
        h->state = WANTS_CERTIFICATE;
        return;
    }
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
    uint32_t size = h->frame.size - 4;
    if (!expected(h, h->frame.message[0]))
        fail(h, UNEXPECTED_MESSAGE, HS_PROTOCOL);
    else if (h->frame.message[0] == CERTIFICATE || h->frame.message[0] == CERTIFICATE_REQUEST) {
        transcript_add(&h->transcript, h->frame.message, 4);
        memset(&h->stream, 0, sizeof h->stream);
        h->stream.type = h->frame.message[0];
        h->stream.left = size;
        h->frame.have = 0;
        if (!size)
            fail(h, DECODE_ERROR, HS_PROTOCOL);
    } else if (h->frame.size > sizeof h->frame.message)
        fail(h, INTERNAL_ERROR, HS_PROTOCOL);
}

static void take_message(hs_t *h, later_t *l) {
    reader_t r = {h->frame.message + 4, h->frame.message + h->frame.size, false};
    uint8_t type = h->frame.message[0];
    h->frame.have = 0;
    switch (type) {
    case SERVER_HELLO: take_hello(h, r); return;     // these two add themselves to the transcript
    case FINISHED: take_finished(h, r, l); return;
    case ENCRYPTED_EXTENSIONS: take_extensions(h, r); break;
    case CERTIFICATE_VERIFY: take_verify(h, r); break;
    }
    transcript_add(&h->transcript, h->frame.message, h->frame.size);
}

void hs_take(hs_t *h, later_t *l, hs_level_t level, const uint8_t *data, uint32_t n) {
    while (n && !h->fault.alert) {
        if (level != h->level || h->done)  // also the rest of a record after the message that ends its keys
            return fail(h, UNEXPECTED_MESSAGE, HS_PROTOCOL);
        if (h->stream.left) {
            uint32_t part = n < h->stream.left ? n : h->stream.left;
            take_stream(h, data, part);
            data += part;
            n -= part;
            continue;
        }
        if (frame_take(&h->frame, &data, &n))
            take_head(h);
        if (!h->fault.alert && frame_whole(&h->frame))
            take_message(h, l);
    }
}

void hs_wipe(hs_t *h) {
    crypto_wipe(h, sizeof *h);
}
