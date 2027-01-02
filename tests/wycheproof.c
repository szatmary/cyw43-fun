// SPDX-License-Identifier: MIT
// The curves and signatures that both TLS handshakes use, on a PC, for wycheproof.py. Lines of the input, all numbers in hex:
//   shared GROUP SECRET PUBLIC
//   ecdsa CURVE HASH KEY SIGNATURE        HASH, here and below: of the message. Its length says which one
//   pss HASH N E SIGNATURE
//   pkcs1 HASH N E SIGNATURE
// The answer: what came out of shared, "yes" for a good signature, else "no"
#include <stdio.h>
#include <stdlib.h>
#include "curve.h"
#include "../firmware/tls/hs/chain.c"  // for pss_good()

typedef struct {
    uint8_t *data;
    uint32_t n;
} bytes_t;

void side_pause(void) {}

static int numbers(uint8_t *to, unsigned n) {
    arc4random_buf(to, n);
    return 1;
}

static bytes_t from_hex(const char *text) {  // in memory of its own size, so that the sanitizer sees every byte too many
    bytes_t b = {malloc(strlen(text) / 2), 0};
    for (unsigned v; sscanf(text + 2 * b.n, "%2x", &v) == 1;)
        b.data[b.n++] = v;
    return b;
}

static const br_hash_class *hash_of(uint32_t n) {
    return n == 32 ? &br_sha256_vtable : n == 48 ? &br_sha384_vtable : &br_sha512_vtable;
}

static bool pkcs1_good(bytes_t hash, const br_rsa_public_key *key, bytes_t signature) {
    const uint8_t *oid = hash.n == 32 ? BR_HASH_OID_SHA256 : hash.n == 48 ? BR_HASH_OID_SHA384 : BR_HASH_OID_SHA512;
    uint8_t found[64];
    return rsa_verify(signature.data, signature.n, oid, hash.n, key, found) && !memcmp(found, hash.data, hash.n);
}

int main(void) {
    static char line[1 << 18];
    curve_random(numbers);
    while (fgets(line, sizeof line, stdin)) {
        bytes_t b[4] = {0};
        if (!strchr(line, '\n'))
            abort();  // longer than line[]
        char *what = strsep(&(char *){line}, " "), *rest = line + strlen(what) + 1;
        rest[strcspn(rest, "\n")] = 0;
        for (int i = 0; i < 4 && rest; i++)
            b[i] = from_hex(strsep(&rest, " "));
        br_rsa_public_key rsa = {b[1].data, b[1].n, b[2].data, b[2].n};
        uint8_t shared[32];
        bool good;
        if (!strcmp(what, "shared"))
            good = curve_shared(b[0].data[0], b[1].data, b[2].data, b[2].n, shared);
        else if (!strcmp(what, "ecdsa"))
            good = ec_verify(&ec_impl, b[1].data, b[1].n, &(br_ec_public_key){b[0].data[0], b[2].data, b[2].n}, b[3].data, b[3].n);
        else if (!strcmp(what, "pss"))
            good = pss_good(hash_of(b[0].n), b[0].data, &rsa, b[3].data, b[3].n);
        else
            good = pkcs1_good(b[0], &rsa, b[3]);
        for (int i = 0; good && !strcmp(what, "shared") && i < 32; i++)
            printf("%02x", shared[i]);
        puts(!good ? "no" : strcmp(what, "shared") ? "yes" : "");
        fflush(stdout);
        for (int i = 0; i < 4; i++)
            free(b[i].data);
    }
}
