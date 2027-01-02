// SPDX-License-Identifier: MIT
#include "tls_client.h"
#include <string.h>
#include "ec.h"
#include "inner.h"
#include "../crypto/ecc.h"

static br_ssl_engine_context *engine;  // of the handshake in work

br_prng_seeder br_prng_seeder_system(const char **name) {
    if (name)
        *name = "none";
    return 0;
}

static int ec_rng(uint8_t *to, unsigned n) {  // only used in a handshake
    if (!engine)
        return 0;
    br_hmac_drbg_generate(&engine->rng, to, n);
    return 1;
}

// ---- Setup --------------------------------------------------------------------------------------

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
    br_ssl_engine_set_rsavrfy(g, certificates_rsa);
    br_ssl_engine_set_ec(g, &ec_impl);
    br_ssl_engine_set_ecdsa(g, certificates_ecdsa);
    for (int k = 0; k < 3; k++)
        br_ssl_engine_set_hash(g, br_sha256_ID + k, certificate_hashes[k]);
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

// ---- Sessions -----------------------------------------------------------------------------------

static struct {
    br_ssl_session_parameters p;
    tls_peer_t peer;
    verdict_t verdict;
} sessions[TLS_SESSIONS];
static uint32_t next_session;

static int find_session(const tls_peer_t *peer) {
    for (int k = 0; k < TLS_SESSIONS; k++)
        if (sessions[k].p.session_id_len && same_peer(&sessions[k].peer, peer))
            return k;
    return -1;
}

static bool resume(br_ssl_client_context *c, const tls_peer_t *peer, tls_decide_t decide, uint32_t now) {
    int k = find_session(peer);
    if (k < 0 || !verdict_holds(&sessions[k].verdict, decide, now))
        return false;
    br_ssl_engine_set_session_parameters(&c->eng, &sessions[k].p);
    return true;
}

void tls_client_begin(br_ssl_client_context *c, const tls_peer_t *peer, tls_find_root_t find, tls_decide_t decide, uint32_t now) {
    engine = &c->eng;
    uECC_set_rng(ec_rng);
    br_ssl_engine_set_x509(engine, certificates_begin(find, decide, now));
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
    sessions[k].verdict = *certificates_verdict();
}

// ---- Keys ---------------------------------------------------------------------------------------

static void copy_gcm(tls_keys_t *k, const br_sslrec_gcm_context *from) {
    const br_aes_big_ctr_keys *aes = (const void *)&from->bc;
    k->aes_bytes = aes->num_rounds == 10 ? 16 : 32;
    br_range_enc32be(k->key, aes->skey, k->aes_bytes / 4);  // the schedule begins with the key itself
    memcpy(k->iv, from->iv, sizeof from->iv);
    k->number = from->seq;
}

static void copy_chapol(tls_keys_t *k, const br_sslrec_chapol_context *from) {
    memcpy(k->key, from->key, sizeof k->key);
    memcpy(k->iv, from->iv, sizeof k->iv);
    k->number = from->seq;
}

void tls_client_keys(tls_reader_t *reader, tls_writer_t *writer, const br_ssl_client_context *c) {
    const br_ssl_engine_context *engine = &c->eng;
    memset(reader, 0, sizeof *reader);
    memset(writer, 0, sizeof *writer);
    reader->form = writer->form = TLS_12;
    aead_forget();
    if (engine->in.vtable == &br_sslrec_in_gcm_vtable.inner) {
        copy_gcm(&reader->keys, &engine->in.gcm);
        copy_gcm(&writer->keys, &engine->out.gcm);
    } else {
        copy_chapol(&reader->keys, &engine->in.chapol);
        copy_chapol(&writer->keys, &engine->out.chapol);
    }
}
