// SPDX-License-Identifier: MIT
// The engine of modules/net/homekit as a program on a PC, on 127.0.0.1: program <file of the store>
// [bytes] bytes: gives the engine at most so many received bytes at once. Prints its port, and then
// what happens. Commands:
//   set <number> <value>   from the application
//   skip <ms>              moves the clock
//   store good|bad|waits   how saving works from now on
//   records                the discovery data
#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include "accessory.h"
#include "hk_ip.h"

typedef struct {
    int fd, number;
    uint8_t in[700], out[HK_IP_SEND];
    uint32_t in_bytes, out_at, out_bytes;
    bool in_ended, out_ended;
    uint8_t ring[HK_IP_RING_MIN];
} link_t;

static hk_ip_t h;
static link_t links[HK_SESSIONS];
static uint32_t skipped;

static enum { GOOD, BAD, WAITS } saving;

static const char *path;
static uint32_t most = sizeof links[0].in;

static uint32_t now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000 + skipped;
}

static void check(bool good, const char *what) {
    if (good)
        return;
    perror(what);
    exit(1);
}

static float value_of(uint32_t id, hk_value_t v) {
    return id == HUE || id == TEMPERATURE ? v.f : v.i;
}

static void command(char *line) {
    unsigned id, ms;
    float f;
    char word[8], text[HK_IP_RECORD];
    if (sscanf(line, "set %u %f", &id, &f) == 2) {
        bool is_float = id == HUE || id == TEMPERATURE;
        hk_value_t v = {.f = f};
        if (!is_float)
            v.i = f;
        printf("set %d\n", hk_set(&h.hk, id, v));
    } else if (sscanf(line, "skip %u", &ms) == 1) {
        skipped += ms;
        printf("skipped\n");
    } else if (sscanf(line, "store %7s", word) == 1) {
        saving = word[0] == 'g' ? GOOD : word[0] == 'b' ? BAD : WAITS;
        printf("store\n");
    } else {
        for (int i = 0; hk_ip_record(&h.hk, i, text); i++)
            printf("%s;", text);
        printf("\n");
    }
}

static void save(void) {
    uint32_t wanted = h.hk.store_wanted;
    if (wanted == h.hk.store_saved || saving == WAITS)
        return;
    h.hk.store_failed = saving == BAD;
    if (saving == GOOD) {
        FILE *f = fopen(path, "wb");
        check(f && fwrite(&h.hk.store, sizeof h.hk.store, 1, f) == 1 && !fclose(f), path);
    }
    h.hk.store_saved = wanted;
}

static void tell(void) {
    uint32_t id;
    hk_value_t v;
    while (hk_take_written(&h.hk, &id, &v))
        printf("written %u %g\n", id, value_of(id, v));
    if (h.hk.news & HK_NEWS_IDENTIFY)
        printf("identify\n");
    if (h.hk.news & HK_NEWS_PAIRED)
        printf("paired %d\n", hk_paired(&h.hk));
    h.hk.news = 0;
}

static void drop(link_t *l) {
    hk_ip_close(&h, l->number);
    close(l->fd);
    l->fd = -1;
}

static void take(int listener) {
    int fd = accept(listener, NULL, NULL);
    if (fd < 0)
        return;
    int i = 0, spare = hk_ip_dispensable(&h);
    while (i < HK_SESSIONS && links[i].fd >= 0)
        i++;
    if (i == HK_SESSIONS && spare >= 0) {
        for (i = 0; links[i].number != spare; i++) {
        }
        drop(&links[i]);
    }
    if (i == HK_SESSIONS) {
        close(fd);
        return;
    }
    fcntl(fd, F_SETFL, O_NONBLOCK);
    links[i] = (link_t){.fd = fd, };
    links[i].number = hk_ip_open(&h, now_ms(), links[i].ring, sizeof links[i].ring);
    check(links[i].number >= 0, "hk_ip_open");
}

static void step(link_t *l) {
    if (!l->in_bytes && !l->in_ended) {
        ssize_t n = recv(l->fd, l->in, most, 0);
        l->in_bytes = n > 0 ? n : 0;
        l->in_ended = !n;
    }
    if (l->in_bytes) {
        uint32_t n = hk_ip_rx(&h, l->number, l->in, l->in_bytes);
        l->in_bytes -= n;
        memmove(l->in, l->in + n, l->in_bytes);
    } else if (l->in_ended) {
        hk_ip_rx_end(&h, l->number);
    }
    if (!l->out_bytes) {
        const uint8_t *data;
        l->out_bytes = hk_ip_tx(&h, l->number, now_ms(), &data);
        check(l->out_bytes <= sizeof l->out, "hk_ip_tx");
        if (l->out_bytes)
            memcpy(l->out, data, l->out_bytes);
        l->out_at = 0;
    }
    if (l->out_bytes) {
        ssize_t n = send(l->fd, l->out + l->out_at, l->out_bytes, 0);
        if (n > 0) {
            l->out_at += n;
            l->out_bytes -= n;
        }
    }
    http_want_t want = hk_ip_poll(&h, l->number, now_ms());
    if (want == HTTP_END && !l->out_bytes && !l->out_ended) {
        shutdown(l->fd, SHUT_WR);
        l->out_ended = true;
    }
    if (want == HTTP_RESET || (want == HTTP_CLOSE && !l->out_bytes))
        drop(l);
}

static bool commands(void) {
    static char line[100];
    static size_t bytes;
    struct pollfd p = {.fd = 0, .events = POLLIN};
    if (poll(&p, 1, 0) != 1)
        return true;
    ssize_t n = read(0, line + bytes, 1);
    if (n <= 0)
        return false;
    bytes += line[bytes] != '\n';
    if (line[bytes] == '\n' || bytes == sizeof line - 1) {
        line[bytes] = 0;
        command(line);
        bytes = 0;
    }
    return true;
}

int main(int count, char **arguments) {
    hk_table_t table;
    hk_store_t store = {0};
    uint8_t random[64];
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t size = sizeof a;
    check(count >= 2, "arguments");
    path = arguments[1];
    if (count > 2)
        most = atoi(arguments[2]);
    setvbuf(stdout, NULL, _IOLBF, 0);
    signal(SIGPIPE, SIG_IGN);
    for (int i = 0; i < HK_SESSIONS; i++)
        links[i].fd = -1;
    FILE *f = fopen(path, "rb");
    if (f) {
        check(fread(&store, sizeof store, 1, f) == 1, path);
        fclose(f);
    }
    arc4random_buf(random, sizeof random);
    check(!homekit_table(&accessory, &table), "homekit_table");
    check(hk_start(&h.hk, &table, &store, random, sizeof random), "hk_start");
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    check(listener >= 0 && !bind(listener, (struct sockaddr *)&a, sizeof a) &&
              !listen(listener, 16) && !getsockname(listener, (struct sockaddr *)&a, &size),
          "listen");
    fcntl(listener, F_SETFL, O_NONBLOCK);
    printf("%d\n", ntohs(a.sin_port));
    while (commands()) {
        bool busy = false;
        take(listener);
        for (int i = 0; i < 16; i++)
            busy = hk_work(&h.hk);
        for (int i = 0; i < HK_SESSIONS; i++)
            if (links[i].fd >= 0)
                step(&links[i]);
        save();
        tell();
        if (!busy)
            usleep(300);
    }
}
