// SPDX-License-Identifier: MIT
// Runs firmware/tls/tls_record.c on a PC for tests/tls_native.py. Each job on stdin is a job_t and the bytes of the
// other side; each answer on stdout an answer_t, the genuine text, and a record of our own with the same text.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "tls_record.h"

typedef struct {
    uint32_t form;  // tls_form_t
    uint32_t shaking;
    uint32_t gcm, key_bytes;
    uint8_t key[32], iv[12];
    uint32_t bytes;
    uint32_t first, then;  // how it is cut: the length of the first piece and of the others
    uint32_t room;
} job_t;

typedef struct {
    int32_t error;
    uint32_t goodbyes, asked;
    uint32_t given;  // text, also what was forged
    uint32_t sure, sealed;
    uint32_t handshake, changes;  // bytes of messages for a handshake, and records that say ChangeCipherSpec
} answer_t;

static void need(bool good) {
    if (!good)
        abort();
}

static uint32_t smaller(uint32_t a, uint32_t b) {
    return a < b ? a : b;
}

static void keys(const job_t *j, tls_reader_t *reader, tls_writer_t *writer) {
    memset(reader, 0, sizeof *reader);
    reader->keys.aes_bytes = j->gcm ? j->key_bytes : 0;
    memcpy(reader->keys.key, j->key, sizeof j->key);
    memcpy(reader->keys.iv, j->iv, sizeof j->iv);
    reader->form = j->form;
    reader->shaking = j->shaking;
    *writer = (tls_writer_t){reader->keys, j->form};
    aead_forget();
}

// The same record, with the text in parts of a size that comes from the test
static void check_parts(tls_writer_t *w, const uint8_t *text, uint32_t bytes, uint32_t part, const uint8_t *whole) {
    uint32_t before = tls_before(w);
    uint8_t head[TLS_BEFORE], tail[TLS_AFTER];
    tls_seal_begin(w, TLS_DATA, bytes, head);
    need(!memcmp(head, whole, before));
    for (uint32_t at = 0, n; at < bytes; at += n) {
        n = smaller(part, bytes - at);
        uint8_t *p = malloc(n);
        memcpy(p, text + at, n);
        tls_seal_text(w, p, n);
        need(!memcmp(p, whole + before + at, n));
        free(p);
    }
    tls_seal_end(w, tail);
    need(!memcmp(tail, whole + before + bytes, tls_after(w)));
}

// Another connection works in between, and takes the place of the expanded keys
static void others_work(void) {
    static tls_writer_t k = {{.aes_bytes = 32, .key = {1}}, TLS_12};
    uint8_t record[TLS_BEFORE + 20 + TLS_AFTER];
    uint32_t n = 20;
    tls_seal(&k, TLS_DATA, record + TLS_BEFORE, &n);
}

int main(void) {
    job_t j;
    while (fread(&j, sizeof j, 1, stdin) == 1) {
        uint8_t *all = malloc(j.bytes + 1), *text = malloc(j.bytes + 1);
        need(fread(all, 1, j.bytes, stdin) == j.bytes);
        tls_reader_t r;
        tls_writer_t w;
        answer_t a = {0};
        keys(&j, &r, &w);
        for (uint32_t at = 0, piece = j.first; at < j.bytes && !a.error; at += piece, piece = j.then) {
            piece = smaller(piece, j.bytes - at);
            uint8_t *p = malloc(piece), *from = p;  // of its own, so the sanitizer sees every byte too many
            memcpy(p, all + at, piece);
            for (uint32_t left = piece, n; left && !a.error; from += n, left -= n) {
                n = left;
                bool inside = tls_reader_left(&r);
                tls_found_t found = tls_reader_take(&r, from, &n, j.room);
                need(n <= left);
                need(r.gave <= n && r.gave <= j.room && (found != TLS_TEXT || r.gave));
                memcpy(text + a.given, from + n - r.gave, r.gave);  // the text is the end of what it took
                a.given += r.gave;
                if (found == TLS_SURE && r.type == TLS_DATA) {
                    a.given -= r.work.text - r.content;  // TLS 1.3: the type and zeros after it
                    a.sure = a.given;
                } else if (inside && !tls_reader_left(&r) && found != TLS_BROKEN)
                    a.given = a.sure;  // a record that was not for the program
                if (found == TLS_SURE && r.type == TLS_HANDSHAKE)
                    a.handshake += r.content;
                a.changes += found == TLS_SURE && r.type == TLS_CHANGE;
                a.goodbyes += found == TLS_GOODBYE;
                a.asked += found == TLS_ASKS;
                if (found == TLS_BROKEN)
                    a.error = r.error;
            }
            free(p);
            others_work();
        }
        uint32_t n = smaller(a.sure, TLS_RECORD_MAX);
        tls_writer_t same = w;
        uint8_t *own = malloc(TLS_BEFORE + n + TLS_AFTER);
        memcpy(own + TLS_BEFORE, text, n);
        uint8_t *start = tls_seal(&w, j.form == TLS_PLAIN ? TLS_HANDSHAKE : TLS_DATA, own + TLS_BEFORE, &n);
        a.sealed = n;
        if (j.form != TLS_PLAIN)
            check_parts(&same, text, n - tls_before(&w) - tls_after(&w), j.then, start);
        fwrite(&a, sizeof a, 1, stdout);
        fwrite(text, 1, a.sure, stdout);
        fwrite(start, 1, n, stdout);
        fflush(stdout);
        free(own);
        free(text);
        free(all);
    }
}
