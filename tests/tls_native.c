// SPDX-License-Identifier: MIT
// Runs modules/net/tls/tls_record.c on a PC for tests/tls_native.py. Each job on stdin is a job_t and the bytes of the
// other side; each answer on stdout an answer_t, the genuine text, and a record of our own with the same text.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "tls_record.h"

typedef struct {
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
} answer_t;

static void need(bool good) {
    if (!good)
        abort();
}

static uint32_t smaller(uint32_t a, uint32_t b) {
    return a < b ? a : b;
}

static void keys(const job_t *j, tls_reader_t *reader, tls_keys_t *writer) {
    static br_ssl_engine_context e;
    memset(&e, 0, sizeof e);
    if (j->gcm) {
        br_sslrec_in_gcm_vtable.init(&e.in.gcm.vtable.in, &br_aes_big_ctr_vtable, j->key, j->key_bytes, br_ghash_ctmul, j->iv);
        br_sslrec_out_gcm_vtable.init(&e.out.gcm.vtable.out, &br_aes_big_ctr_vtable, j->key, j->key_bytes, br_ghash_ctmul, j->iv);
    } else {
        br_sslrec_in_chapol_vtable.init(&e.in.chapol.vtable.in, br_chacha20_ct_run, br_poly1305_ctmul_run, j->key, j->iv);
        br_sslrec_out_chapol_vtable.init(&e.out.chapol.vtable.out, br_chacha20_ct_run, br_poly1305_ctmul_run, j->key, j->iv);
    }
    tls_record_keys(reader, writer, &e);
}

// The same record, with the text in parts of a size that comes from the test
static void check_parts(tls_keys_t *w, const uint8_t *text, uint32_t bytes, uint32_t part, const uint8_t *whole) {
    uint32_t before = tls_before(w);
    uint8_t head[TLS_BEFORE], tag[TLS_AFTER];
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
    tls_seal_end(w, tag);
    need(!memcmp(tag, whole + before + bytes, sizeof tag));
}

// Another connection works in between, and takes the place of the expanded keys
static void others_work(void) {
    static tls_keys_t k = {.aes_bytes = 32, .key = {1}};
    uint8_t record[TLS_BEFORE + 20 + TLS_AFTER];
    size_t n = 20;
    tls_seal(&k, TLS_DATA, record + TLS_BEFORE, &n);
}

int main(void) {
    job_t j;
    while (fread(&j, sizeof j, 1, stdin) == 1) {
        uint8_t *all = malloc(j.bytes + 1), *text = malloc(j.bytes + 1);
        need(fread(all, 1, j.bytes, stdin) == j.bytes);
        tls_reader_t r;
        tls_keys_t w;
        answer_t a = {0};
        keys(&j, &r, &w);
        for (uint32_t at = 0, piece = j.first; at < j.bytes && !a.error; at += piece, piece = j.then) {
            piece = smaller(piece, j.bytes - at);
            uint8_t *p = malloc(piece), *from = p;  // of its own, so the sanitizer sees every byte too many
            memcpy(p, all + at, piece);
            for (uint32_t left = piece, n; left && !a.error; from += n, left -= n) {
                n = left;
                tls_found_t found = tls_reader_take(&r, from, &n, j.room);
                need(n <= left);
                if (found == TLS_TEXT) {
                    need(n && n <= j.room);
                    memcpy(text + a.given, from, n);
                    a.given += n;
                }
                if (found == TLS_SURE)
                    a.sure = a.given;
                a.goodbyes += found == TLS_GOODBYE;
                a.asked += found == TLS_ASKS;
                if (found == TLS_BROKEN)
                    a.error = r.error;
            }
            free(p);
            others_work();
        }
        size_t n = smaller(a.sure, TLS_RECORD_MAX);
        tls_keys_t same = w;
        uint8_t *own = malloc(TLS_BEFORE + n + TLS_AFTER);
        memcpy(own + TLS_BEFORE, text, n);
        uint8_t *start = tls_seal(&w, TLS_DATA, own + TLS_BEFORE, &n);
        a.sealed = n;
        check_parts(&same, text, n - tls_before(&w) - TLS_AFTER, j.then, start);
        fwrite(&a, sizeof a, 1, stdout);
        fwrite(text, 1, a.sure, stdout);
        fwrite(start, 1, n, stdout);
        fflush(stdout);
        free(own);
        free(text);
        free(all);
    }
}
