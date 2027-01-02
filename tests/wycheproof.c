// SPDX-License-Identifier: MIT
// The curves and signatures that both TLS handshakes use, on a PC, for wycheproof.py. Lines of the input, all numbers in hex:
//   shared GROUP SECRET PUBLIC
//   ecdsa CURVE HASH KEY SIGNATURE        HASH, here and below: of the message. Its length says which one
//   hmac KEY MESSAGE                      answers with the MAC of each of the three hashes, one after the other
//   pss HASH N E SIGNATURE
//   pkcs1 HASH N E SIGNATURE
// The answer: what came out of shared, "yes" for a good signature, else "no"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "curve.h"
#include "key.h"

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
        tls_key_t rsa = {KEY_RSA, true, b[1].data, b[2].data, b[1].n, b[2].n};
        tls_key_t point = {b[0].n && b[0].data[0] == 0x17 ? KEY_P256 : KEY_P384, true, b[2].data, NULL, b[2].n, 0};
        uint8_t shared[32];
        bool good = true;
        if (!strcmp(what, "shared"))
            good = curve_shared(b[0].data[0], b[1].data, b[2].data, b[2].n, shared);
        else if (!strcmp(what, "ecdsa"))
            good = key_signed_ecdsa(&point, b[1].data, b[1].n, b[3].data, b[3].n);
        else if (!strcmp(what, "pss"))
            good = key_signed_pss(&rsa, b[0].n, b[0].data, b[3].data, b[3].n);
        else if (!strcmp(what, "pkcs1"))
            good = key_signed_pkcs1(&rsa, b[0].n, b[0].data, b[3].data, b[3].n);
        else {
            uint8_t mac[HASH_MOST];
            for (hash_t kind = HASH_SHA256; kind <= HASH_SHA512; kind += 16) {
                hash_mac(kind, b[0].data, b[0].n, b[1].data, b[1].n, mac);
                for (uint32_t i = 0; i < kind; i++)
                    printf("%02x", mac[i]);
            }
        }
        for (int i = 0; good && !strcmp(what, "shared") && i < 32; i++)
            printf("%02x", shared[i]);
        puts(!good ? "no" : strcmp(what, "shared") && strcmp(what, "hmac") ? "yes" : "");
        fflush(stdout);
        for (int i = 0; i < 4; i++)
            free(b[i].data);
    }
}
