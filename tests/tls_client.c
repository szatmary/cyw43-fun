// The TLS client of the chip, firmware/tls/tls_client.c, on this PC, for tls_client_native.py. Lines of the input:
//   root NAME KEY              in hex: the only root
//   time T                     Unix time
//   open PORT NAME HOW [HASH]  one connection to this PC. HOW: strict = without tls_decide_t, first = it returns what our own
//                              check says, pin = it only looks at the hash of the key
// The answer to open: the error of BearSSL (0 = connected), and the fault and hash of each time it had to decide
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "tls_client.h"

static uint8_t root_name[32], root_key[TLS_KEY_BYTES], pin[32];
static uint32_t root_bytes, now;
static bool by_pin;
static char told[400];

void side_pause(void) {}

static uint32_t from_hex(const char *text, uint8_t *to, uint32_t size) {
    uint32_t n = 0;
    for (unsigned v; n < size && sscanf(text + 2 * n, "%2x", &v) == 1; n++)
        to[n] = v;
    return n;
}

static uint32_t find(const uint8_t name[32], uint32_t index, uint8_t key[TLS_KEY_BYTES]) {
    if (index || memcmp(name, root_name, 32))
        return 0;
    memcpy(key, root_key, root_bytes);
    return root_bytes;
}

static bool decide(const uint8_t key_hash[32], hs_error_t fault) {
    size_t n = strlen(told);
    n += snprintf(told + n, sizeof told - n, " %d ", fault);
    for (int i = 0; i < 32; i++)
        n += snprintf(told + n, sizeof told - n, "%02x", key_hash[i]);
    return by_pin ? !memcmp(key_hash, pin, 32) : !fault;
}

static int run(br_ssl_engine_context *g, int s) {  // until the handshake or the connection is over
    for (;;) {
        unsigned state = br_ssl_engine_current_state(g);
        size_t n;
        ssize_t r = 0;
        if (state & BR_SSL_CLOSED)
            return br_ssl_engine_last_error(g);
        if (state & BR_SSL_SENDAPP)
            return 0;
        if (state & BR_SSL_SENDREC) {
            uint8_t *b = br_ssl_engine_sendrec_buf(g, &n);
            if ((r = write(s, b, n)) > 0)
                br_ssl_engine_sendrec_ack(g, r);
        } else {
            uint8_t *b = br_ssl_engine_recvrec_buf(g, &n);
            if ((r = read(s, b, n)) > 0)
                br_ssl_engine_recvrec_ack(g, r);
        }
        if (r <= 0)
            return -1;
    }
}

static int one(uint32_t port, const char *name, tls_decide_t how) {
    static br_ssl_client_context c;
    static uint8_t in[837], out[1100];  // as in the chip
    tls_peer_t peer = {.port = port};
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    uint8_t seed[32];
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0 || connect(s, (void *)&to, sizeof to))
        return -1;
    snprintf(peer.name, sizeof peer.name, "%s", name);
    arc4random_buf(seed, sizeof seed);
    tls_client_setup(&c, in, sizeof in, out, sizeof out);
    br_ssl_engine_inject_entropy(&c.eng, seed, sizeof seed);
    tls_client_begin(&c, &peer, find, how, now);
    int e = run(&c.eng, s);
    if (!e) {
        tls_client_remember(&c, &peer);
        br_ssl_engine_close(&c.eng);  // OpenSSL forgets the session without a goodbye
        run(&c.eng, s);
    }
    close(s);
    return e;
}

int main(void) {
    static char line[2000];
    while (fgets(line, sizeof line, stdin)) {
        char *a[5] = {"", "", "", "", ""};
        int n = 0;
        for (char *w = strtok(line, " \n"); w && n < 5; w = strtok(NULL, " \n"))
            a[n++] = w;
        told[0] = 0;
        int r = 0;
        if (!strcmp(a[0], "root")) {
            from_hex(a[1], root_name, sizeof root_name);
            root_bytes = from_hex(a[2], root_key, sizeof root_key);
        } else if (!strcmp(a[0], "time"))
            now = strtoul(a[1], NULL, 0);
        else {
            by_pin = !strcmp(a[3], "pin");
            from_hex(a[4], pin, sizeof pin);
            r = one(atoi(a[1]), a[2], strcmp(a[3], "strict") ? decide : NULL);
        }
        printf("%d%s\n", r, told);
        fflush(stdout);
    }
}
