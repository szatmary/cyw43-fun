// The check of certificates of the Pico, pico/tls/x509.c, on this PC, for x509_native.py. Lines of the input:
//   root NAME KEY          in hex: one more root, SHA-256 of its name and its key
//   time T                 Unix time
//   check NAME PIECE FILE...  the certificates of these files in DER, the server's first, handed over in pieces of PIECE bytes
// The answer to check: the fault (x509_fault_t), the hash of the server's key or -, the end of the chain's dates, and how
// many signatures were checked
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "spki.h"
#include "x509.h"

enum { ROOTS = 4 };
static tls_root_t roots[ROOTS];
static uint8_t keys[ROOTS][X509_KEY_BYTES];
static uint32_t root_count, now, checks;

void side_pause(void) {}

static uint32_t from_hex(const char *text, uint8_t *to, uint32_t size) {
    uint32_t n = 0;
    for (unsigned v; n < size && sscanf(text + 2 * n, "%2x", &v) == 1; n++)
        to[n] = v;
    return n;
}

static bool is_signed(const uint8_t *key, uint32_t key_bytes, bool rsa, hash_t kind, const uint8_t *hash, const uint8_t *signature, uint32_t n) {
    checks++;
    return spki_signed(key, key_bytes, rsa, kind, hash, signature, n);
}

static void check(char **a, int count) {
    static x509_t c;
    uint32_t piece = atoi(a[2]);
    x509_begin(&c, a[1], now, roots, root_count, is_signed);
    checks = 0;
    for (int i = 3; i < count; i++) {
        FILE *f = fopen(a[i], "rb");
        if (!f || fseek(f, 0, SEEK_END))
            exit(2);
        long size = ftell(f);
        uint8_t *der = malloc(size + 1);  // each piece is a copy of its own size, so that reading past it is seen
        rewind(f);
        if (fread(der, 1, size, f) != (size_t)size)
            exit(2);
        fclose(f);
        x509_certificate(&c, size);
        for (long at = 0; at < size; at += piece) {
            uint32_t n = size - at < piece ? size - at : piece;
            uint8_t *part = malloc(n);
            memcpy(part, der + at, n);
            x509_bytes(&c, part, n);
            free(part);
        }
        x509_certificate_end(&c);
        free(der);
    }
    printf("%d ", x509_end(&c));
    for (int i = 0; i < 32 && c.key_known; i++)
        printf("%02x", c.key_hash[i]);
    printf("%s %u %u\n", c.key_known ? "" : "-", c.until, checks);
}

int main(void) {
    static char line[8000];
    while (fgets(line, sizeof line, stdin)) {
        char *a[40];
        int n = 0;
        for (char *w = strtok(line, " \n"); w && n < 40; w = strtok(NULL, " \n"))
            a[n++] = w;
        if (n > 2 && !strcmp(a[0], "root") && root_count < ROOTS) {
            from_hex(a[1], roots[root_count].name, 32);
            roots[root_count].bytes = from_hex(a[2], keys[root_count], X509_KEY_BYTES);
            roots[root_count].key = keys[root_count];
            root_count++;
            puts("ok");
        } else if (n > 1 && !strcmp(a[0], "time")) {
            now = strtoul(a[1], NULL, 0);
            puts("ok");
        } else if (n > 2 && !strcmp(a[0], "check"))
            check(a, n);
        else
            puts("?");
        fflush(stdout);
    }
}
