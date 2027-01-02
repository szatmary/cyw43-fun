// SPDX-License-Identifier: MIT
#include "server.h"
#include <string.h>
#include "chain.h"
#include "common.h"
#include "monocypher.h"
#include "wire.h"
#include "../aead.h"
#include "../key.h"
#include "../../base/side.h"

enum { WANTS_HELLO, WANTS_FINISHED };  // state

enum { ECDSA_P256_SHA256 = 0x0403, PSK_WITH_KEY_EXCHANGE = 1 };

static void fail(serve_t *s, int alert, hs_error_t error) {
    if (!s->fault.alert)
        s->fault = (hs_fault_t){alert, error};
}

// What is in s->message, up to `end`
static void send(serve_t *s, hs_level_t level, const uint8_t *end) {
    transcript_add(&s->transcript, s->message, end - s->message);
    s->setup.carrier->send(s->setup.to, level, s->message, end - s->message);
}

static writer_t begin(serve_t *s, uint32_t type, uint8_t **body) {
    writer_t w = {s->message, s->message + sizeof s->message, false};
    put_number(&w, type, 1);
    *body = put_begin(&w, 3);
    return w;
}

// A list of numbers of two bytes: whether `value` is one of them. *bad: it is no such list
static bool listed(reader_t list, uint32_t value, bool *bad) {
    bool found = false;
    *bad |= !read_left(&list) || read_left(&list) % 2;
    while (read_left(&list))
        found |= read_number(&list, 2) == value;
    return found;
}

// The length of the next list, which is skipped. 0 also if it is not all there
static uint32_t skip_list(reader_t *r, int bytes) {
    reader_t list = read_list(r, bytes);
    return read_left(&list);
}

// ---- Sessions -----------------------------------------------------------------------------------
// The board keeps nothing: a ticket is the secret of its session, closed with a key that only this board has, and that is new
// after each start. Who steals a ticket cannot open it, and who repeats one gains nothing, as there is a new key exchange
// each time and no data before it.

typedef struct {
    uint8_t suite[2], made[4], psk[HASH_MAX];
} session_t;

enum { TICKET_BYTES = 12 + AEAD_TAG + sizeof(session_t) };  // nonce, tag, session_t

static tls_keys_t ticket_key;  // for ChaCha20-Poly1305, the cipher of the records. Only the key counts
static bool ticket_key_made;

static bool ticket_close(serve_t *s, const uint8_t *psk, uint8_t to[TICKET_BYTES]) {
    session_t session = {{s->suite >> 8, s->suite}, {s->setup.now >> 24, s->setup.now >> 16, s->setup.now >> 8, s->setup.now}, {0}};
    tls_work_t work;
    if (!ticket_key_made && !s->setup.random(ticket_key.key, sizeof ticket_key.key))
        return false;
    ticket_key_made = true;
    if (!s->setup.random(to, 12))  // 2^32 tickets of one start would have the same one twice with a chance of 2^-33
        return false;
    memcpy(session.psk, psk, suite_hash(s->suite));
    memcpy(to + 12 + AEAD_TAG, &session, sizeof session);
    crypto_wipe(&session, sizeof session);
    aead_begin(&ticket_key, &work, to, NULL, 0);
    aead_seal(&ticket_key, &work, to + 12 + AEAD_TAG, sizeof session);
    aead_tag(&ticket_key, &work, to + 12);
    return true;
}

// True = it is one of ours, for this suite's hash and young enough: s->psk has its secret
static bool ticket_open(serve_t *s, reader_t ticket) {
    session_t session;
    tls_work_t work;
    uint8_t tag[AEAD_TAG];
    if (!ticket_key_made || read_left(&ticket) != TICKET_BYTES)
        return false;
    memcpy(&session, ticket.at + 12 + AEAD_TAG, sizeof session);
    aead_begin(&ticket_key, &work, ticket.at, NULL, 0);
    aead_open(&ticket_key, &work, (uint8_t *)&session, sizeof session);
    aead_tag(&ticket_key, &work, tag);
    uint32_t suite = session.suite[0] << 8 | session.suite[1];
    uint32_t made = (uint32_t)session.made[0] << 24 | session.made[1] << 16 | session.made[2] << 8 | session.made[3];
    bool good = same_bytes(tag, ticket.at + 12, AEAD_TAG) && suite_hash(suite) == suite_hash(s->suite) && s->setup.now >= made &&
                s->setup.now - made < SERVE_TICKET_S;
    if (good)
        memcpy(s->psk, session.psk, HASH_MAX);
    crypto_wipe(&session, sizeof session);
    return good;
}

// The client goes on with a session if its ClientHello has a ticket of ours, and proves that it has the secret with a MAC
// over all of the message before the list with this MAC. Only the first ticket is looked at: ours get one per connection
static bool take_ticket(serve_t *s, reader_t extensions) {
    bool found, modes_found, bad = false, with_exchange = false;
    reader_t offer = find_extension(extensions, PRE_SHARED_KEY, &found);
    reader_t modes_body = find_extension(extensions, PSK_MODES, &modes_found), modes = read_list(&modes_body, 1);
    if (modes_found && (!read_all(&modes_body) || !read_left(&modes)))
        fail(s, DECODE_ERROR, HS_PROTOCOL);
    if (!found)
        return false;
    if (offer.end != extensions.end)  // it has to be the last one, as the MAC is over all before it
        fail(s, ILLEGAL_PARAMETER, HS_PROTOCOL);
    if (!modes_found)
        fail(s, MISSING_EXTENSION, HS_PROTOCOL);
    while (read_left(&modes))
        with_exchange |= read_number(&modes, 1) == PSK_WITH_KEY_EXCHANGE;
    reader_t tickets = read_list(&offer, 2);
    const uint8_t *signed_end = offer.at;
    reader_t macs = read_list(&offer, 2), ticket = read_list(&tickets, 2), mac = read_list(&macs, 1);
    read_number(&tickets, 4);  // its age, which matters only for data before the handshake
    bad |= !read_all(&offer) || !read_left(&ticket) || read_left(&mac) < 32;
    while (read_left(&tickets)) {  // the others
        bad |= !skip_list(&tickets, 2);
        read_number(&tickets, 4);
    }
    while (read_left(&macs))
        bad |= skip_list(&macs, 1) < 32;
    bad |= tickets.bad;
    if (bad)
        fail(s, DECODE_ERROR, HS_PROTOCOL);
    if (s->fault.alert || !with_exchange || !ticket_open(s, ticket))
        return false;

    hash_t hash = suite_hash(s->suite);
    uint8_t key[HASH_MAX], ours[HASH_MAX];
    transcript_t t;
    schedule_t schedule;
    transcript_start(&t);  // of nothing
    transcript_choose(&t, hash);
    schedule_start(&schedule, hash, s->psk);
    schedule_derive(&schedule, "res binder", &t, key);
    t = s->transcript;
    transcript_add(&t, s->message, signed_end - s->message);
    transcript_choose(&t, hash);
    finished_mac(hash, key, &t, ours);
    crypto_wipe(&schedule, sizeof schedule);
    crypto_wipe(key, sizeof key);
    if (read_left(&mac) != hash || !same_bytes(ours, mac.at, hash))
        fail(s, DECRYPT_ERROR, HS_DAMAGED);
    return !s->fault.alert;
}

// After the handshake: a ticket for the next connection
static void send_ticket(serve_t *s) {
    static const uint8_t nonce[1];  // one ticket for each connection, so they need no numbers
    hash_t hash = suite_hash(s->suite);
    uint8_t resumption[HASH_MAX], psk[HASH_MAX], ticket[TICKET_BYTES], add[4], *body;
    schedule_derive(&s->schedule, "res master", &s->transcript, resumption);
    expand_label(hash, resumption, "resumption", nonce, sizeof nonce, psk, hash);
    bool made = ticket_close(s, psk, ticket) && s->setup.random(add, sizeof add);
    crypto_wipe(resumption, sizeof resumption);
    crypto_wipe(psk, sizeof psk);
    if (!made)
        return fail(s, INTERNAL_ERROR, HS_RANDOM);
    writer_t w = begin(s, NEW_SESSION_TICKET, &body);
    put_number(&w, SERVE_TICKET_S, 4);
    put_bytes(&w, add, sizeof add);
    put_number(&w, sizeof nonce, 1);
    put_bytes(&w, nonce, sizeof nonce);
    put_number(&w, sizeof ticket, 2);
    put_bytes(&w, ticket, sizeof ticket);
    put_number(&w, 0, 2);  // no extensions: no data before the handshake
    put_end(&w, body, 3);
    s->setup.carrier->send(s->setup.to, HS_APPLICATION, s->message, w.at - s->message);
}

// ---- ServerHello and HelloRetryRequest ----------------------------------------------------------

// public: our key. NULL = a HelloRetryRequest that asks for a key of s->group
static void send_hello(serve_t *s, reader_t session, const uint8_t *public) {
    static const uint8_t retry[32] = {0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
                                      0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c};
    uint8_t random[32], id[32], *body, *e;
    uint32_t id_bytes = read_left(&session);
    memcpy(id, session.at, id_bytes);  // it is in the message that we overwrite now
    if (public && !s->setup.random(random, sizeof random))
        return fail(s, INTERNAL_ERROR, HS_RANDOM);
    writer_t w = begin(s, SERVER_HELLO, &body);
    put_number(&w, TLS_1_2, 2);
    put_bytes(&w, public ? random : retry, 32);
    put_number(&w, id_bytes, 1);
    put_bytes(&w, id, id_bytes);
    put_number(&w, s->suite, 2);
    put_number(&w, 0, 1);  // no compression
    uint8_t *extensions = put_begin(&w, 2);
    e = extension(&w, SUPPORTED_VERSIONS);
    put_number(&w, TLS_1_3, 2);
    put_end(&w, e, 2);
    e = extension(&w, KEY_SHARE);
    put_number(&w, s->group, 2);
    if (public) {
        put_number(&w, curve_public_bytes(s->group), 2);
        put_bytes(&w, public, curve_public_bytes(s->group));
    }
    put_end(&w, e, 2);
    if (s->resumed) {
        e = extension(&w, PRE_SHARED_KEY);
        put_number(&w, 0, 2);  // the first ticket
        put_end(&w, e, 2);
    }
    put_end(&w, extensions, 2);
    put_end(&w, body, 3);
    send(s, HS_PLAIN, w.at);
}

// ---- What we send encrypted ---------------------------------------------------------------------

bool serve_identity_fits(const serve_identity_t *identity) {
    reader_t chain = {identity->chain, identity->chain + identity->chain_bytes, false};
    uint32_t bytes = 4 + 1 + 3, count = 0;
    while (read_left(&chain)) {
        reader_t certificate = read_list(&chain, 2);
        bytes += 3 + read_left(&certificate) + 2;
        count += read_left(&certificate) > 0;
        chain.bad |= !read_left(&certificate);
    }
    return !chain.bad && count && bytes <= SERVE_MESSAGE_MAX;
}

static void send_certificate(serve_t *s) {
    const serve_identity_t *identity = s->setup.identity;
    reader_t chain = {identity->chain, identity->chain + identity->chain_bytes, false};
    uint8_t *body;
    writer_t w = begin(s, CERTIFICATE, &body);
    put_number(&w, 0, 1);  // no context: nobody has asked
    uint8_t *list = put_begin(&w, 3);
    while (read_left(&chain)) {
        reader_t certificate = read_list(&chain, 2);
        put_number(&w, read_left(&certificate), 3);
        put_bytes(&w, certificate.at, read_left(&certificate));
        put_number(&w, 0, 2);  // no extensions
    }
    put_end(&w, list, 3);
    put_end(&w, body, 3);
    if (w.full || chain.bad)  // serve_identity_fits() was not asked
        return fail(s, INTERNAL_ERROR, HS_PROTOCOL);
    send(s, HS_HANDSHAKE, w.at);
}

// Proves that we have the key of the certificate: a signature of all messages so far. This is the long calculation
static void send_verify(serve_t *s) {
    uint8_t sum[HASH_SHA256], signature[KEY_ECDSA_MAX], *body;
    uint32_t n;
    signed_hash(true, HASH_SHA256, &s->transcript, sum);
    if (!key_sign_ecdsa(s->setup.identity->key, sum, sizeof sum, signature, &n))
        return fail(s, INTERNAL_ERROR, HS_RANDOM);
    writer_t w = begin(s, CERTIFICATE_VERIFY, &body);
    put_number(&w, ECDSA_P256_SHA256, 2);
    put_number(&w, n, 2);
    put_bytes(&w, signature, n);
    put_end(&w, body, 3);
    send(s, HS_HANDSHAKE, w.at);
}

static void send_finished(serve_t *s) {
    hash_t hash = suite_hash(s->suite);
    uint8_t *body;
    writer_t w = begin(s, FINISHED, &body);
    finished_mac(hash, s->ours, &s->transcript, put_space(&w, hash));
    put_end(&w, body, 3);
    send(s, HS_HANDSHAKE, w.at);
}

// All that follows the ServerHello, up to our Finished. shared: of the key exchange
static void send_flight(serve_t *s, later_t *l, const uint8_t *shared) {
    static const uint8_t no_extensions[] = {ENCRYPTED_EXTENSIONS, 0, 0, 2, 0, 0};
    schedule_start(&s->schedule, suite_hash(s->suite), s->resumed ? s->psk : NULL);
    schedule_next(&s->schedule, shared, 32);
    schedule_derive(&s->schedule, "c hs traffic", &s->transcript, s->theirs);
    schedule_derive(&s->schedule, "s hs traffic", &s->transcript, s->ours);
    s->level = HS_HANDSHAKE;
    s->setup.carrier->secret(s->setup.to, HS_HANDSHAKE, false, s->suite, s->theirs);
    s->setup.carrier->secret(s->setup.to, HS_HANDSHAKE, true, s->suite, s->ours);
    memcpy(s->message, no_extensions, sizeof no_extensions);
    send(s, HS_HANDSHAKE, s->message + sizeof no_extensions);
    if (!s->resumed) {
        send_certificate(s);
        if (!s->fault.alert)
            send_verify(s);
    }
    if (s->fault.alert)
        return;
    send_finished(s);
    // The secrets of the data depend on the messages up to here. They are used when the client has proved itself
    *l = (later_t){.carrier = s->setup.carrier, .to = s->setup.to, .suite = s->suite, .server = true};
    schedule_next(&s->schedule, NULL, 0);
    schedule_derive(&s->schedule, "c ap traffic", &s->transcript, l->theirs);
    schedule_derive(&s->schedule, "s ap traffic", &s->transcript, l->ours);
    s->state = WANTS_FINISHED;
}

// ---- ClientHello --------------------------------------------------------------------------------

// The first of our suites that the client knows. 0 = none
static uint32_t choose_suite(reader_t offered, bool *bad) {
    for (uint32_t i = 0; i < HS_SUITES; i++)
        if (listed(offered, hs_suites[i], bad))
            return hs_suites[i];
    return 0;
}

// The client's key for the first of our curves that it has sent one for. Without any, the first that it knows: then the
// reader is empty, and we ask for a key. False = nothing in common, or there is a fault
static bool choose_group(serve_t *s, reader_t extensions, reader_t *key) {
    bool groups_found, shares_found, bad = false;
    reader_t groups_body = find_extension(extensions, SUPPORTED_GROUPS, &groups_found), groups = read_list(&groups_body, 2);
    reader_t shares_body = find_extension(extensions, KEY_SHARE, &shares_found), shares = read_list(&shares_body, 2);
    if (!groups_found || !shares_found) {
        fail(s, MISSING_EXTENSION, HS_PROTOCOL);
        return false;
    }
    uint32_t wanted = 0, known = 0;
    for (uint32_t i = HS_GROUPS; i--;) {
        if (listed(groups, hs_groups[i], &bad))
            known = hs_groups[i];
        for (reader_t rest = shares; read_left(&rest);) {
            uint32_t group = read_number(&rest, 2);
            reader_t share = read_list(&rest, 2);
            bad |= rest.bad || !read_left(&share);
            if (group == hs_groups[i] && (!s->retried || group == s->group)) {
                wanted = group;
                *key = share;
            }
        }
    }
    if (bad || !read_all(&groups_body) || !read_all(&shares_body))
        fail(s, DECODE_ERROR, HS_PROTOCOL);
    else if (!known)
        fail(s, HANDSHAKE_FAILURE, HS_PROTOCOL);
    else if (!wanted && s->retried)  // we have asked for one
        fail(s, ILLEGAL_PARAMETER, HS_PROTOCOL);
    if (!wanted)
        *key = (reader_t){0};
    s->group = wanted ? wanted : known;
    return !s->fault.alert;
}

static void check_version(serve_t *s, reader_t extensions) {
    bool found, bad = false;
    reader_t body = find_extension(extensions, SUPPORTED_VERSIONS, &found), versions = read_list(&body, 1);
    bool ours = found && listed(versions, TLS_1_3, &bad);
    if (found && (bad || !read_all(&body)))
        fail(s, DECODE_ERROR, HS_PROTOCOL);
    else if (!ours)  // TLS 1.2 or less, which we do not speak
        fail(s, PROTOCOL_VERSION, HS_PROTOCOL);
}

// Whether the client can check our signature
static void check_signatures(serve_t *s, reader_t extensions) {
    bool found, bad = false;
    reader_t body = find_extension(extensions, SIGNATURE_ALGORITHMS, &found), schemes = read_list(&body, 2);
    if (!found)
        return fail(s, MISSING_EXTENSION, HS_PROTOCOL);
    bool ours = listed(schemes, ECDSA_P256_SHA256, &bad);
    if (bad || !read_all(&body))
        fail(s, DECODE_ERROR, HS_PROTOCOL);
    else if (!ours)
        fail(s, HANDSHAKE_FAILURE, HS_PROTOCOL);
}

// The name that the client asks for. We have one certificate for all, so only its form counts
static void check_name(serve_t *s, reader_t extensions) {
    bool found;
    reader_t body = find_extension(extensions, SERVER_NAME, &found), names = read_list(&body, 2);
    bool bad = !read_all(&body) || !read_left(&names);
    while (read_left(&names)) {
        read_number(&names, 1);
        bad |= !skip_list(&names, 2);
    }
    if (found && bad)
        fail(s, DECODE_ERROR, HS_PROTOCOL);
}

static void take_hello(serve_t *s, later_t *l, reader_t r) {
    uint32_t version = read_number(&r, 2);
    read_bytes(&r, 32);  // its random number, which counts by being in the messages
    reader_t session = read_list(&r, 1), offered = read_list(&r, 2), compression = read_list(&r, 1), extensions = {0}, key;
    if (read_left(&r))  // those of TLS 1.2 may have none
        extensions = read_list(&r, 2);
    bool bad = read_left(&session) > 32;
    uint32_t suite = choose_suite(offered, &bad);
    int alert = read_all(&r) && !bad ? list_fault(extensions) : DECODE_ERROR;
    if (alert)
        return fail(s, alert, HS_PROTOCOL);
    check_version(s, extensions);
    if (version != TLS_1_2 || read_left(&compression) != 1 || compression.at[0] || (s->retried && suite != s->suite))
        fail(s, ILLEGAL_PARAMETER, HS_PROTOCOL);
    else if (!suite)
        fail(s, HANDSHAKE_FAILURE, HS_PROTOCOL);
    check_name(s, extensions);
    if (s->fault.alert || !choose_group(s, extensions, &key))
        return;
    s->suite = suite;
    s->middlebox = read_left(&session);
    if (!read_left(&key)) {  // no key that we can use: the client shall send one, and all before counts as its hash only
        transcript_add(&s->transcript, s->message, s->frame.size);
        transcript_choose(&s->transcript, suite_hash(suite));
        transcript_retry(&s->transcript);
        s->retried = true;
        return send_hello(s, session, NULL);
    }
    s->resumed = take_ticket(s, extensions);
    if (!s->resumed && !s->fault.alert)
        check_signatures(s, extensions);
    uint8_t secret[32], public[PUBLIC_MAX], shared[32];
    if (s->fault.alert)
        return;
    if (!curve_pair(s->group, secret, public))
        return fail(s, INTERNAL_ERROR, HS_RANDOM);
    side_pause();  // X25519 has none inside, and here are two of them
    if (!curve_shared(s->group, secret, key.at, read_left(&key), shared))
        fail(s, ILLEGAL_PARAMETER, HS_PROTOCOL);
    crypto_wipe(secret, sizeof secret);
    if (!s->fault.alert) {
        transcript_add(&s->transcript, s->message, s->frame.size);
        transcript_choose(&s->transcript, suite_hash(suite));
        send_hello(s, session, public);
    }
    if (!s->fault.alert)
        send_flight(s, l, shared);
    crypto_wipe(shared, sizeof shared);
}

// ---- Finished of the client ---------------------------------------------------------------------

static void take_finished(serve_t *s, later_t *l, reader_t r) {
    uint8_t mac[HASH_MAX];
    hash_t hash = suite_hash(s->suite);
    const uint8_t *theirs = read_bytes(&r, hash);
    if (!read_all(&r))
        return fail(s, DECODE_ERROR, HS_PROTOCOL);
    finished_mac(hash, s->theirs, &s->transcript, mac);
    if (!same_bytes(mac, theirs, hash))
        return fail(s, DECRYPT_ERROR, HS_DAMAGED);
    transcript_add(&s->transcript, s->message, s->frame.size);
    s->level = HS_APPLICATION;
    s->setup.carrier->secret(s->setup.to, HS_APPLICATION, false, s->suite, l->theirs);
    s->setup.carrier->secret(s->setup.to, HS_APPLICATION, true, s->suite, l->ours);
    send_ticket(s);
    s->done = !s->fault.alert;
}

// ---- Messages -----------------------------------------------------------------------------------

void serve_start(serve_t *s, const serve_setup_t *setup) {
    memset(s, 0, sizeof *s);
    s->setup = *setup;
    s->frame = (frame_t){s->message, sizeof s->message, 0, 0};
    transcript_start(&s->transcript);
    curve_random(setup->random);
}

void serve_take(serve_t *s, later_t *l, hs_level_t level, const uint8_t *data, uint32_t n) {
    while (n && !s->fault.alert) {
        if (level != s->level || s->done)  // also the rest of a record after the message that ends its keys
            return fail(s, UNEXPECTED_MESSAGE, HS_PROTOCOL);
        if (frame_take(&s->frame, &data, &n)) {
            if (s->message[0] != (s->state == WANTS_HELLO ? CLIENT_HELLO : FINISHED))
                fail(s, UNEXPECTED_MESSAGE, HS_PROTOCOL);
            else if (s->frame.size > s->frame.room)
                fail(s, INTERNAL_ERROR, HS_PROTOCOL);
        }
        if (s->fault.alert || !frame_whole(&s->frame))
            continue;
        reader_t r = {s->message + 4, s->message + s->frame.size, false};
        s->frame.have = 0;
        if (s->state == WANTS_HELLO)
            take_hello(s, l, r);
        else
            take_finished(s, l, r);
    }
}

void serve_wipe(serve_t *s) {
    crypto_wipe(s, sizeof *s);
}
