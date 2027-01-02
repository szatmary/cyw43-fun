// SPDX-License-Identifier: MIT
// pico/tls/tls_identity.c on a PC, for identity_native.py: identity_native chain|key < file. Writes what the chip would
// get; the exit code is 0, or 1 and the reason on stdout
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "tls_identity.h"

static bool put(void *to, const uint8_t *data, uint32_t n) {
    if (n > IDENTITY_PART)
        abort();
    uint32_t *left = to;
    if (n > *left)
        return false;
    *left -= n;
    fwrite(data, 1, n, stdout);
    return true;
}

int main(int argc, char **argv) {
    uint8_t *data = malloc(1 << 16), secret[32];
    uint32_t n = fread(data, 1, 1 << 16, stdin), room = argc > 2 ? atoi(argv[2]) : 1 << 16;
    data = realloc(data, n ? n : 1);  // so that the sanitizer sees each byte too many
    if (!strcmp(argv[1], "chain")) {
        int count = identity_chain(data, n, put, &room);
        fprintf(stderr, "%d", count);
        return count <= 0;
    }
    int e = identity_key(data, n, secret);
    if (e)
        printf("%d", e);
    else
        fwrite(secret, 1, 32, stdout);
    return e != 0;
}
