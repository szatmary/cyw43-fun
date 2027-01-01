// SPDX-License-Identifier: MIT AND (BSD-2-Clause OR CC0-1.0)
// The loops of Monocypher's scalarmult(), ge_scalarmult_base() and crypto_eddsa_check_equation(),
// cut into steps, see LICENSE-monocypher.md. They use its field arithmetic, which is private to
// monocypher.c: that file is compiled as a part of this one.
#include "monocypher.c"
#include "crypto_slices.h"
#include "monocypher-ed25519.h"

enum { X25519, SIGN, CHECK };

enum { LADDER_STEPS = 16, BASE_STEPS = 4, CHECK_STEPS = 8 };  // in one slice, each about 2 ms

_Static_assert(sizeof(ge) == 4 * sizeof(fe) && sizeof(ge_cached) == 4 * sizeof(fe),
               "see crypto_slices_t");
_Static_assert(sizeof(slide_ctx) == 4 && P_W_SIZE == 2, "see crypto_slices_t");

static void hash3(u8 h[32], const u8 *a, const u8 *b, const u8 *message, size_t bytes) {
    u8 hash[64];
    crypto_sha512_ctx ctx;
    crypto_sha512_init(&ctx);
    crypto_sha512_update(&ctx, a, 32);
    if (b)
        crypto_sha512_update(&ctx, b, 32);
    crypto_sha512_update(&ctx, message, bytes);
    crypto_sha512_final(&ctx, hash);
    crypto_eddsa_reduce(h, hash);
    WIPE_BUFFER(hash);
}

// ---- X25519 -------------------------------------------------------------------------------------

void crypto_slices_x25519(crypto_slices_t *s, const u8 secret[32], const u8 public[32]) {
    s->kind = X25519;
    s->at = 255;
    crypto_eddsa_trim_scalar(s->scalar, secret);
    fe_frombytes(s->ladder.x1, public);
    fe_1(s->ladder.x2);
    fe_0(s->ladder.z2);
    fe_copy(s->ladder.x3, s->ladder.x1);
    fe_1(s->ladder.z3);
    s->ladder.swap = 0;
}

static void ladder_step(crypto_slices_t *s, int pos) {
    i32 *x2 = s->ladder.x2, *z2 = s->ladder.z2, *x3 = s->ladder.x3, *z3 = s->ladder.z3;
    fe t0, t1;
    int b = scalar_bit(s->scalar, pos), swap = s->ladder.swap ^ b;
    fe_cswap(x2, x3, swap);
    fe_cswap(z2, z3, swap);
    s->ladder.swap = b;
    fe_sub(t0, x3, z3);
    fe_sub(t1, x2, z2);
    fe_add(x2, x2, z2);
    fe_add(z2, x3, z3);
    fe_mul(z3, t0, x2);
    fe_mul(z2, z2, t1);
    fe_sq(t0, t1);
    fe_sq(t1, x2);
    fe_add(x3, z3, z2);
    fe_sub(z2, z3, z2);
    fe_mul(x2, t1, t0);
    fe_sub(t1, t1, t0);
    fe_sq(z2, z2);
    fe_mul_small(z3, t1, 121666);
    fe_sq(x3, x3);
    fe_add(t0, t0, z3);
    fe_mul(z3, s->ladder.x1, z2);
    fe_mul(z2, t1, t0);
    WIPE_BUFFER(t0);
    WIPE_BUFFER(t1);
}

static bool x25519_step(crypto_slices_t *s) {
    if (s->at) {
        for (int i = 0; i < LADDER_STEPS && s->at; i++)
            ladder_step(s, --s->at);
        return false;
    }
    fe_cswap(s->ladder.x2, s->ladder.x3, s->ladder.swap);
    fe_cswap(s->ladder.z2, s->ladder.z3, s->ladder.swap);
    fe_invert(s->ladder.z2, s->ladder.z2);
    fe_mul(s->ladder.x2, s->ladder.x2, s->ladder.z2);
    fe_tobytes(s->result, s->ladder.x2);
    return true;
}

// ---- Signing ------------------------------------------------------------------------------------

void crypto_slices_sign(crypto_slices_t *s, const u8 key[64], const u8 *message, size_t bytes) {
    static const u8 half_mod_L[32] = {
        247, 233, 122, 46, 141, 49, 9, 44, 107, 206, 123, 81, 239, 124, 111, 10,
        0,   0,   0,   0,  0,   0,  0, 0,  0,   0,   0,   0,  0,   0,   0,   8,
    };
    static const u8 half_ones[32] = {
        142, 74,  204, 70,  186, 24,  118, 107, 184, 231, 190, 57,  250, 173, 119, 99,
        255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 7,
    };
    u8 a[64];
    s->kind = SIGN;
    s->at = 32;
    s->sign.public = key + 32;
    s->sign.message = message;
    s->sign.bytes = bytes;
    crypto_sha512(a, key, 32);
    crypto_eddsa_trim_scalar(s->sign.a, a);
    hash3(s->sign.r, a + 32, NULL, message, bytes);
    crypto_eddsa_mul_add(s->scalar, s->sign.r, half_mod_L, half_ones);
    ge_zero((ge *)s->sign.sum);
    WIPE_BUFFER(a);
}

static void base_step(crypto_slices_t *s, int i) {
    ge *p = (ge *)s->sign.sum, tmp_d;
    fe tmp_a, tmp_b;
    ge_precomp tmp_c;
    fe_1(tmp_c.Yp);
    fe_1(tmp_c.Ym);
    fe_0(tmp_c.T2);
    ge_double(p, p, &tmp_d);
    lookup_add(p, &tmp_c, tmp_a, tmp_b, b_comb_low, s->scalar, i);
    lookup_add(p, &tmp_c, tmp_a, tmp_b, b_comb_high, s->scalar, i + 128);
    WIPE_BUFFER(tmp_a);
    WIPE_BUFFER(tmp_b);
    WIPE_CTX(&tmp_c);
    WIPE_CTX(&tmp_d);
}

static bool sign_step(crypto_slices_t *s) {
    u8 h[32];
    if (s->at) {
        for (int i = 0; i < BASE_STEPS; i++)
            base_step(s, --s->at);
        return false;
    }
    ge_tobytes(s->result, (ge *)s->sign.sum);
    hash3(h, s->result, s->sign.public, s->sign.message, s->sign.bytes);
    crypto_eddsa_mul_add(s->result + 32, h, s->sign.a, s->sign.r);
    return true;
}

// ---- Checking -----------------------------------------------------------------------------------

enum { READ_A = 1002, READ_R = 1001, TABLE = 1000 };  // `at` before the loop

void crypto_slices_check(crypto_slices_t *s, const u8 signature[64], const u8 public[32],
                         const u8 *message, size_t bytes) {
    s->kind = CHECK;
    s->at = READ_A;
    s->good = false;
    COPY(s->check.signature, signature, 64);
    COPY(s->check.public, public, 32);
    hash3(s->check.hash, signature, public, message, bytes);
}

static void make_table(crypto_slices_t *s) {
    ge *minus_a = (ge *)s->check.sum, minus_a2, tmp;
    ge_cached *table = (ge_cached *)s->check.table;
    slide_ctx *h_slide = (slide_ctx *)&s->check.slides[0];
    slide_ctx *s_slide = (slide_ctx *)&s->check.slides[1];
    ge_double(&minus_a2, minus_a, &tmp);
    ge_cache(&table[0], minus_a);
    ge_add(&tmp, &minus_a2, &table[0]);
    ge_cache(&table[1], &tmp);
    slide_init(h_slide, s->check.hash);
    slide_init(s_slide, s->check.signature + 32);
    s->at = MAX(h_slide->next_check, s_slide->next_check) + 1;
    ge_zero(minus_a);  // from here on the sum
}

static void check_bit(crypto_slices_t *s, int i) {
    ge *sum = (ge *)s->check.sum, tmp;
    const ge_cached *table = (const ge_cached *)s->check.table;
    fe t1, t2;
    ge_double(sum, sum, &tmp);
    int h = slide_step((slide_ctx *)&s->check.slides[0], P_W_WIDTH, i, s->check.hash);
    int b = slide_step((slide_ctx *)&s->check.slides[1], B_W_WIDTH, i, s->check.signature + 32);
    if (h > 0)
        ge_add(sum, sum, &table[h / 2]);
    if (h < 0)
        ge_sub(sum, sum, &table[-h / 2]);
    if (b > 0)
        ge_madd(sum, sum, b_window + b / 2, t1, t2);
    if (b < 0)
        ge_msub(sum, sum, b_window + -b / 2, t1, t2);
}

static bool check_step(crypto_slices_t *s) {
    ge *sum = (ge *)s->check.sum, *minus_r = (ge *)s->check.minus_r;
    u32 s32[8];
    switch (s->at) {
    case READ_A:
        load32_le_buf(s32, s->check.signature + 32, 8);
        s->at = READ_R;
        return is_above_l(s32) || ge_frombytes_neg_vartime(sum, s->check.public);
    case READ_R:
        s->at = TABLE;
        return ge_frombytes_neg_vartime(minus_r, s->check.signature);
    case TABLE:
        make_table(s);
        return false;
    }
    for (int i = 0; i < CHECK_STEPS && s->at; i++)
        check_bit(s, --s->at);
    if (s->at)
        return false;
    ge_cached cached;
    ge_cache(&cached, minus_r);
    ge_add(sum, sum, &cached);
    for (int i = 0; i < 3; i++)
        ge_double(sum, sum, minus_r);
    s->good = fe_isequal(sum->Y, sum->Z);
    return true;
}

bool crypto_slices_step(crypto_slices_t *s) {
    bool finished = s->kind == X25519 ? x25519_step(s)
                    : s->kind == SIGN ? sign_step(s)
                                      : check_step(s);
    if (finished) {
        crypto_wipe(s->scalar, sizeof s->scalar);
        crypto_wipe(&s->check, sizeof s->check);  // the largest one of the union
    }
    return finished;
}
