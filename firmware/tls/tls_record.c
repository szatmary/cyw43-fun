// SPDX-License-Identifier: MIT
#include "tls_record.h"
#include <string.h>
#include "hs/fault.h"

enum { HEADER, NONCE, TEXT, TAG };  // stage
enum { VERSION = 0x0303 };          // in the header of every record, also with TLS 1.3

static uint32_t smaller(uint32_t a, uint32_t b) {
    return a < b ? a : b;
}

static void put16(uint8_t *to, uint32_t v) {
    to[0] = v >> 8;
    to[1] = v;
}

static void put64(uint8_t *to, uint64_t v) {
    for (int i = 0; i < 8; i++)
        to[i] = v >> (56 - 8 * i);
}

// ---- Both directions ----------------------------------------------------------------------------

// The nonce, and what the tag covers besides the text. header: the 5 bytes of the record. explicit: the 8 bytes after
// them, which AES-GCM has with TLS 1.2
static void begin_text(tls_keys_t *k, tls_form_t form, tls_work_t *w, const uint8_t *header, uint32_t text, const uint8_t *explicit) {
    uint8_t aad[13], nonce[12], number[8];
    put64(number, k->number++);
    memcpy(nonce, k->iv, sizeof nonce);
    for (int i = 0; i < 8; i++)
        nonce[4 + i] = form == TLS_12 && k->aes_bytes ? explicit[i] : nonce[4 + i] ^ number[i];
    if (form == TLS_13)
        memcpy(aad, header, 5);
    else {
        memcpy(aad, number, 8);
        memcpy(aad + 8, header, 3);
        put16(aad + 11, text);
    }
    aead_begin(k, w, nonce, aad, form == TLS_13 ? 5 : 13);
}

// ---- To send ------------------------------------------------------------------------------------

static tls_work_t sealing;

uint32_t tls_before(const tls_writer_t *w) {
    return w->form == TLS_12 && w->keys.aes_bytes ? 5 + 8 : 5;
}

uint32_t tls_after(const tls_writer_t *w) {
    return w->form == TLS_PLAIN ? 0 : w->form == TLS_12 ? AEAD_TAG : 1 + AEAD_TAG;
}

void tls_seal_begin(tls_writer_t *w, int type, uint32_t text, uint8_t *before) {
    sealing.type = type;
    before[0] = w->form == TLS_13 ? TLS_DATA : type;
    put16(before + 1, VERSION);
    put16(before + 3, tls_before(w) - 5 + text + tls_after(w));
    if (w->form == TLS_PLAIN)
        return;
    if (tls_before(w) > 5)
        put64(before + 5, w->keys.number);
    begin_text(&w->keys, w->form, &sealing, before, text, before + 5);
}

void tls_seal_text(const tls_writer_t *w, uint8_t *data, uint32_t n) {
    if (w->form != TLS_PLAIN)
        aead_seal(&w->keys, &sealing, data, n);
}

void tls_seal_end(const tls_writer_t *w, uint8_t *after) {
    if (w->form == TLS_PLAIN)
        return;
    if (w->form == TLS_13) {
        *after = sealing.type;
        aead_seal(&w->keys, &sealing, after++, 1);
    }
    aead_tag(&w->keys, &sealing, after);
}

uint8_t *tls_seal(tls_writer_t *w, int type, uint8_t *text, uint32_t *bytes) {
    uint8_t *start = text - tls_before(w);
    tls_seal_begin(w, type, *bytes, start);
    tls_seal_text(w, text, *bytes);
    tls_seal_end(w, text + *bytes);
    *bytes += tls_before(w) + tls_after(w);
    return start;
}

// ---- Records ------------------------------------------------------------------------------------

static tls_found_t broken(tls_reader_t *r, int error) {
    r->error = error;
    return TLS_BROKEN;
}

static void text_follows(tls_reader_t *r) {
    if (!r->raw)
        begin_text(&r->keys, r->form, &r->work, r->part, r->work.text, r->part + 5);
    r->work.done = 0;
    r->last = 0;
    r->stage = TEXT;
}

static bool known(uint32_t type) {
    return type == TLS_ALERT || type == TLS_HANDSHAKE || type == TLS_DATA;
}

static tls_found_t header(tls_reader_t *r) {
    uint32_t type = r->part[0], bytes = r->part[3] << 8 | r->part[4];
    uint32_t around = r->form == TLS_PLAIN ? 0 : r->form == TLS_12 && r->keys.aes_bytes ? 8 + AEAD_TAG : AEAD_TAG;
    // The one with the first message of a server may say an older version
    if (r->part[1] != VERSION >> 8 || (r->form != TLS_PLAIN && r->part[2] != (VERSION & 0xff)))
        return broken(r, PROTOCOL_VERSION);
    r->raw = r->form == TLS_PLAIN || (type == TLS_CHANGE && r->shaking && r->form == TLS_13);
    if (r->raw) {
        if (type != TLS_CHANGE && (type == TLS_DATA || !known(type)))
            return broken(r, UNEXPECTED_MESSAGE);
        around = 0;
    } else if (r->form == TLS_13 ? type != TLS_DATA : !known(type))
        return broken(r, UNEXPECTED_MESSAGE);
    if (bytes < around + (r->form == TLS_12 ? 0 : 1))  // only TLS 1.2 has records without text
        return broken(r, DECODE_ERROR);
    // A message of a handshake in work goes to the caller from where it is, so it may be long
    bool small = type == TLS_CHANGE || type == TLS_ALERT || (type == TLS_HANDSHAKE && !r->shaking);
    if (bytes - around > (r->form == TLS_13 && !r->raw ? TLS_RECORD_MAX + 256 : small ? TLS_SMALL : TLS_RECORD_MAX))
        return broken(r, RECORD_OVERFLOW);
    r->type = type;
    r->work.text = bytes - around;
    memset(r->small, 0, sizeof r->small);
    if (around > AEAD_TAG)
        r->stage = NONCE;
    else
        text_follows(r);
    return TLS_MORE;
}

// The end of a record that is genuine: what it is, and what it means if that is for us
static tls_found_t complete(tls_reader_t *r) {
    const uint8_t *p = r->small, *end;
    r->stage = HEADER;
    r->content = r->work.text;
    if (r->form == TLS_13 && !r->raw) {
        if (!r->last)
            return broken(r, UNEXPECTED_MESSAGE);
        r->content = r->last - 1;
        r->type = r->inner;
        if (r->content > TLS_RECORD_MAX)
            return broken(r, RECORD_OVERFLOW);
    }
    if (!known(r->type) && !(r->raw && r->type == TLS_CHANGE))
        return broken(r, UNEXPECTED_MESSAGE);
    if (r->type == TLS_DATA)
        return TLS_SURE;
    if (!r->content)
        return broken(r, UNEXPECTED_MESSAGE);
    if (r->type == TLS_HANDSHAKE && (r->shaking || r->form == TLS_13))
        return TLS_SURE;
    if (r->content > TLS_SMALL)
        return broken(r, RECORD_OVERFLOW);
    end = p + r->content;
    if (r->type == TLS_CHANGE)
        return r->content == 1 && p[0] == 1 ? TLS_SURE : broken(r, UNEXPECTED_MESSAGE);
    if (r->type == TLS_HANDSHAKE) {  // TLS 1.2 after its handshake. HelloRequest: type and length are 0
        tls_found_t found = TLS_MORE;
        for (; end - p >= 4 && !(p[0] | p[1] | p[2] | p[3]); p += 4)
            found = TLS_ASKS;
        return p == end ? found : broken(r, UNEXPECTED_MESSAGE);
    }
    for (; end - p >= 2; p += 2)
        if (p[1] == TLS_CLOSE_NOTIFY)
            return TLS_GOODBYE;
        else if (r->form == TLS_13 ? p[1] != USER_CANCELED : p[0] != 1)  // TLS 1.3 has no warnings but this one
            return broken(r, TLS_THEIRS + p[1]);
    return p == end && (r->form != TLS_13 || r->content == 2) ? TLS_MORE : broken(r, UNEXPECTED_MESSAGE);
}

static tls_found_t text(tls_reader_t *r, uint8_t *data, uint32_t *bytes, uint32_t room) {
    tls_work_t *w = &r->work;
    uint32_t n = smaller(*bytes, w->text - w->done), at = w->done;
    *bytes = r->gave = n = r->type == TLS_DATA ? smaller(n, room) : n;
    if (r->raw)
        w->done += n;
    else
        aead_open(&r->keys, w, data, n);
    if (at < TLS_SMALL)
        memcpy(r->small + at, data, smaller(n, TLS_SMALL - at));
    for (uint32_t i = n; i && r->form == TLS_13; i--)
        if (data[i - 1]) {
            r->last = at + i;
            r->inner = data[i - 1];
            break;
        }
    if (w->done < w->text)
        return n ? TLS_TEXT : TLS_MORE;
    if (r->raw)
        return complete(r);
    r->stage = TAG;
    return TLS_TEXT;
}

static bool tag_is_right(tls_reader_t *r) {
    uint8_t tag[AEAD_TAG];
    aead_tag(&r->keys, &r->work, tag);
    uint32_t different = 0;  // the time must not tell where
    for (int i = 0; i < AEAD_TAG; i++)
        different |= tag[i] ^ r->part[i];
    return !different;
}

tls_found_t tls_reader_take(tls_reader_t *r, uint8_t *data, uint32_t *bytes, uint32_t room) {
    r->gave = 0;
    if (r->error) {
        *bytes = 0;
        return TLS_BROKEN;
    }
    if (r->stage == TEXT && r->work.text)
        return text(r, data, bytes, room);
    uint32_t all = r->stage == HEADER ? 5 : r->stage == NONCE ? 8 : AEAD_TAG, n = smaller(*bytes, all - r->have);
    memcpy(r->part + (r->stage == NONCE ? 5 : 0) + r->have, data, n);
    *bytes = n;
    r->have += n;
    if (r->have < all)
        return TLS_MORE;
    r->have = 0;
    if (r->stage == HEADER) {
        tls_found_t found = header(r);
        if (found != TLS_MORE || r->stage != TEXT || r->work.text)
            return found;
        r->stage = TAG;  // TLS 1.2: a record without text
        return TLS_MORE;
    }
    if (r->stage == NONCE) {
        text_follows(r);
        if (!r->work.text)
            r->stage = TAG;
        return TLS_MORE;
    }
    return tag_is_right(r) ? complete(r) : broken(r, BAD_RECORD_MAC);
}

uint32_t tls_reader_left(const tls_reader_t *r) {
    const tls_work_t *w = &r->work;
    uint32_t tag = r->raw ? 0 : AEAD_TAG;
    switch (r->stage) {
    case NONCE: return 8 - r->have + w->text + tag;
    case TEXT: return w->text - w->done + tag;
    case TAG: return tag - r->have;
    default: return 0;
    }
}
