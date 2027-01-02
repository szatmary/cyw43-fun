// SPDX-License-Identifier: MIT
// The DTLS 1.3 client of firmware/tls/dtls on a PC with a real UDP socket, for dtls_native.py. Commands come as lines on
// stdin, events go as lines to stdout:
//   root NAME KEY              hash of the name and the key of a root, in hexadecimal
//   connect PORT NAME NOW SEED [PIN]   PIN: the program decides, and allows the key with this hash
//   send TEXT                  in hexadecimal
//   bye
#include <arpa/inet.h>
#include <ctype.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include "dtls/dtls.h"
#include "hs_numbers.h"

static struct {
    uint8_t name[32], key[TLS_KEY_BYTES];
    uint32_t bytes;
} roots[4];
static uint32_t root_count;
static uint8_t pin[32];
static tls_peer_t peer;
static hs_t h;
static dtls_t d;
static int udp = -1;
static bool shakes;
static uint32_t began;
static uint8_t out[1500];

void side_pause(void) {}

static void need(bool good) {
    if (!good)
        abort();
}

static uint32_t now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static uint32_t from_hex(const char *text, uint8_t *to, uint32_t most) {
    uint32_t n = 0;
    for (unsigned byte; isxdigit(text[2 * n]) && sscanf(text + 2 * n, "%2x", &byte) == 1; to[n++] = byte)
        need(n < most);
    return n;
}

static void say_hex(const char *what, const uint8_t *data, uint32_t n) {
    printf("%s ", what);
    for (uint32_t i = 0; i < n; i++)
        printf("%02x", data[i]);
    printf("\n");
}

static uint8_t *room(void *to, uint32_t bytes) {
    need(to == &d && bytes <= DTLS_DATAGRAM);
    return out;
}

static void go(void *to, uint32_t bytes) {
    send(udp, out, bytes, 0);
}

static const dtls_out_t wire = {room, go};

static uint32_t find_root(const uint8_t wanted[32], uint32_t index, uint8_t key[TLS_KEY_BYTES]) {
    for (uint32_t i = 0; i < root_count; i++)
        if (!memcmp(wanted, roots[i].name, 32) && !index--) {
            memcpy(key, roots[i].key, roots[i].bytes);
            return roots[i].bytes;
        }
    return 0;
}

static bool decide(const uint8_t key_hash[32], hs_error_t fault) {
    return !memcmp(key_hash, pin, 32);
}

static void connect_to(const char *line) {
    char name[128], seed_hex[65], pin_hex[65] = "";
    unsigned port, now;
    need(sscanf(line, "%u %127s %u %64s %64s", &port, name, &now, seed_hex, pin_hex) >= 4);
    if (udp >= 0)
        close(udp);
    udp = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    need(!connect(udp, (struct sockaddr *)&to, sizeof to));
    need(from_hex(seed_hex, seed, sizeof seed) == sizeof seed);
    drawn = 0;
    memset(&peer, 0, sizeof peer);
    strcpy(peer.name, name);
    peer.port = port;
    peer.datagrams = true;
    bool decides = from_hex(pin_hex, pin, sizeof pin) == sizeof pin;
    shakes = true;
    began = now_ms();
    dtls_begin(&d, &(dtls_setup_t){&wire, &d, &h, &peer, now, find_root, decides ? decide : NULL, numbers}, began);
}

static void command(char *line) {
    if (!strncmp(line, "root ", 5)) {
        char *key = strchr(line + 5, ' ');
        need(key && root_count < 4 && from_hex(line + 5, roots[root_count].name, 32) == 32);
        roots[root_count].bytes = from_hex(key + 1, roots[root_count].key, TLS_KEY_BYTES);
        root_count++;
    } else if (!strncmp(line, "connect ", 8))
        connect_to(line + 8);
    else if (!strncmp(line, "send ", 5)) {
        uint8_t record[1500];
        uint32_t n = from_hex(line + 5, record + DTLS_BEFORE, sizeof record - DTLS_AROUND);
        need(d.done && !d.error);
        dtls_seal_text(&d, record + DTLS_BEFORE, n);
        send(udp, record, n + DTLS_AROUND, 0);
    } else if (!strncmp(line, "bye", 3))
        dtls_goodbye(&d);
    else
        abort();
}

static void tell(void) {
    static bool goodbye, over;
    if (shakes && !d.hs) {
        shakes = goodbye = over = false;
        if (!d.error)
            printf("done %u %u %u\n", h.suite, h.resumed, now_ms() - began);
        hs_wipe(&h);
    }
    if (d.error && !over)
        printf("error %u %u %u\n", d.error, d.alert, d.theirs);
    if (d.peer_goodbye && !goodbye)
        printf("goodbye\n");
    over = d.error;
    goodbye = d.peer_goodbye;
    fflush(stdout);
}

int main(void) {
    char line[4096];
    setvbuf(stdin, NULL, _IONBF, 0);
    for (;;) {
        struct pollfd wait[2] = {{0, POLLIN, 0}, {udp, POLLIN, 0}};
        poll(wait, udp < 0 ? 1 : 2, 5);
        if (wait[0].revents) {
            uint32_t n = 0;  // a whole line, byte by byte: nothing of the next one may be taken
            for (char c; n < sizeof line - 1 && read(0, &c, 1) == 1 && c != '\n';)
                line[n++] = c;
            if (!n)
                break;
            line[n] = 0;
            command(line);
        }
        if (udp >= 0 && wait[1].revents & POLLIN) {
            uint8_t *text, *datagram = malloc(2048);  // memory of its own, so that the sanitizer sees each byte too many
            uint32_t text_bytes;
            ssize_t n = recv(udp, datagram, 2048, 0);
            if (n > 0) {
                uint8_t *exact = malloc(n);
                memcpy(exact, datagram, n);
                dtls_take(&d, exact, n, now_ms(), &text, &text_bytes);
                if (text)
                    say_hex("text", text, text_bytes);
                free(exact);
            }
            free(datagram);
        }
        if (udp >= 0)
            dtls_round(&d, now_ms());
        tell();
    }
    dtls_wipe(&d);
    hs_wipe(&h);
}
