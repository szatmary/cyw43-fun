// Test program for firmware/tls, driven by tests/tls.py over USB: one command in a line, and each answer ends with a
// line "= result errno us". A command over its time limit, a crash and a hang end in a restart by the watchdog.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "hardware/watchdog.h"
#include "pico/stdlib.h"
#include "cyw/program.h"
#include "cyw_net_chip.h"
#include "cyw_tls.h"
#include "tls_roots.h"
#include "../limit.h"
#ifdef CYW_NET_HTTP
#include "cyw_http.h"
#endif
#ifdef CYW_NET_MQTT
#include "cyw_mqtt.h"
#endif

#if CYW_NET_BARE
#define cyw_wifi_free() 0ul  // there is no heap
#endif

enum { LIMIT_S = 60, BLOCK = 4096 };

static uint8_t block[BLOCK + 1], expected[BLOCK];

static void read_line(char *text, uint32_t size) {
    for (uint32_t n = 0;;) {
        int c = getchar_timeout_us(1000);
        limit_set(LIMIT_S);
        if (c == '\n') {
            text[n] = 0;
            return;
        }
        if (c >= ' ' && n < size - 1)
            text[n++] = c;
        if (c < 0)
            cyw_print_log();
    }
}

// ---- Data that both sides can make -------------------------------------------------------------

static void pattern(uint8_t *to, uint32_t at, uint32_t n) {
    for (uint32_t i = 0; i < n; i++, at++)
        to[i] = at * 7 + (at >> 8) * 13 + (at >> 16);
}

static bool right(const uint8_t *data, uint32_t at, uint32_t n) {
    pattern(expected, at, n);
    return !memcmp(data, expected, n);
}

#ifdef CYW_NET_HTTP
static uint32_t crc32(uint32_t crc, const uint8_t *data, uint32_t n) {  // as in zlib
    crc = ~crc;
    while (n--) {
        crc ^= *data++;
        for (int i = 0; i < 8; i++)
            crc = crc >> 1 ^ (crc & 1 ? 0xedb88320 : 0);
    }
    return ~crc;
}
#endif

// ---- Connections --------------------------------------------------------------------------------

// What the command "verify" has chosen for the next connections. Prints each time it has to decide
static struct {
    int how;            // 0 = nothing, 1 = it returns first_fault, 2 = by the hash of the key
    uint8_t hash[32];
    int refusal;        // errno
} verifier;

static int verify(void *arg, int first_fault, const uint8_t key_hash[32]) {
    printf("decides %d ", first_fault);
    for (int i = 0; i < 32; i++)
        printf("%02x", key_hash[i]);
    printf("\n");
    return verifier.how == 1 ? first_fault : memcmp(key_hash, arg, 32) ? verifier.refusal : 0;
}

static int begin(const char *name, const char *ip, uint32_t port, bool wait) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
    inet_pton(AF_INET, ip, &a.sin_addr);
    int fd = cyw_socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    cyw_nonblock(fd, !wait);
    bool tls = strcmp(name, "-");
    if ((tls && cyw_setsockopt(fd, SOL_TLS, TLS_HOSTNAME, name, strlen(name))) ||
        (tls && verifier.how && cyw_tls_on_verify(fd, verify, verifier.hash)) ||
        (cyw_connect(fd, (struct sockaddr *)&a, sizeof a) && errno != EINPROGRESS)) {
        int e = errno;
        cyw_closesocket(fd);
        errno = e;
        return -1;
    }
    return fd;
}

static int send_all(int fd, const void *data, uint32_t n) {
    return cyw_send(fd, data, n, 0) == (int)n ? 0 : -1;
}

// Tells the server of tests/tls.py what to do
static int ask(int fd, const char *what, uint32_t n) {
    char text[40];
    return send_all(fd, text, snprintf(text, sizeof text, "%s %lu\n", what, n));
}

// Receives n bytes. pause_ms after each block
static int receive(int fd, uint32_t n, uint32_t pause_ms) {
    for (uint32_t at = 0; at < n;) {
        int k = cyw_recv(fd, block, MIN(n - at, BLOCK), 0);
        if (k <= 0) {
            printf("after %lu bytes\n", at);
            errno = k ? errno : ENODATA;
            return -1;
        }
        if (!right(block, at, k)) {
            printf("wrong data after %lu bytes\n", at);
            errno = EILSEQ;
            return -1;
        }
        at += k;
        sleep_ms(pause_ms);
    }
    return 0;
}

static int send_pattern(int fd, uint32_t n) {
    for (uint32_t at = 0; at < n; at += BLOCK) {
        uint32_t k = MIN(n - at, BLOCK);
        pattern(block, at, k);
        if (send_all(fd, block, k))
            return -1;
    }
    return 0;
}

// Both directions at once. The server sends everything back
static int echo(int fd, uint32_t n) {
    uint32_t out = 0, in = 0;
    if (ask(fd, "echo", n))
        return -1;
    while (in < n) {
        struct pollfd p = {fd, POLLIN | (out < n ? POLLOUT : 0), 0};
        int r = cyw_poll(&p, 1, 10000);
        if (r <= 0) {
            errno = r ? errno : ETIMEDOUT;
            return -1;
        }
        if (p.revents & POLLOUT && out < n) {
            uint32_t k = MIN(n - out, 1000);
            pattern(block, out, k);
            int s = cyw_send(fd, block, k, MSG_DONTWAIT);
            if (s < 0 && errno != EAGAIN)
                return -1;
            out += MAX(s, 0);
        }
        if (p.revents & POLLIN) {
            int k = cyw_recv(fd, block, BLOCK, 0);
            if (k <= 0 || !right(block, in, k)) {
                errno = k < 0 ? errno : k ? EILSEQ : ENODATA;
                return -1;
            }
            in += k;
        }
    }
    return 0;
}

// The server takes n bytes and answers with one
static int upload(int fd, uint32_t n) {
    return ask(fd, "take", n) || send_pattern(fd, n) || cyw_recv(fd, block, 1, 0) != 1 ? -1 : 0;
}

// n bytes in pieces of 50, as one message. The server sends them back
static int pieces(int fd, uint32_t n) {
    if (ask(fd, "echo", n))
        return -1;
    for (uint32_t at = 0, k; at < n; at += k) {
        k = MIN(n - at, 50);
        pattern(block, at, k);
        if (cyw_send(fd, block, k, at + k < n ? MSG_MORE : 0) != (int)k)
            return -1;
    }
    for (uint32_t in = 0; in < n;) {
        int k = cyw_recv(fd, block, BLOCK, 0);
        if (k <= 0 || !right(block, in, k))
            return -1;
        in += k;
    }
    return 0;
}

// As upload(), in records of 1 to 61 bytes
static int small(int fd, uint32_t n) {
    if (ask(fd, "take", n))
        return -1;
    for (uint32_t at = 0, k; at < n; at += k) {
        k = MIN(n - at, 1 + at % 61);
        pattern(block, at, k);
        if (send_all(fd, block, k))
            return -1;
    }
    return cyw_recv(fd, block, 1, 0) != 1 ? -1 : 0;
}

static int one(const char *name, const char *ip, uint32_t port) {
    int fd = begin(name, ip, port, true);
    if (fd < 0)
        return -1;
    int r = ask(fd, "give", 100) || receive(fd, 100, 0), e = errno;
    cyw_closesocket(fd);
    errno = e;
    return r ? -1 : 0;
}

// One connection with TLS, without blocking, while a plain one answers small messages. The longest answer in us
static int beside(const char *name, const char *ip, uint32_t port, uint32_t plain_port) {
    uint32_t longest = 0, count = 0, sum = 0;
    int plain = begin("-", ip, plain_port, true), fd = begin(name, ip, port, false);
    if (plain < 0 || fd < 0 || ask(plain, "echo", 1 << 20))
        return -1;
    for (struct pollfd p = {fd, POLLOUT, 0}; !p.revents; count++) {
        uint32_t t = time_us_32();
        if (send_all(plain, "0123456789", 10) || cyw_recv(plain, block, 10, 0) != 10 || cyw_poll(&p, 1, 0) < 0)
            return -1;
        t = time_us_32() - t;
        longest = MAX(longest, t);
        sum += t;
        if (p.revents & POLLERR)
            return -1;
    }
    printf("%lu answers of a plain connection during the handshake, %lu us each\n", count, sum / count);
    cyw_closesocket(fd);
    cyw_closesocket(plain);
    return longest;
}

// Connections with TLS at the same time, one for each port: all begin together, then each sends `bytes` and gets them back
enum { TOGETHER = 8 };
static int open_together(int *fd, uint32_t count, const char *name, const char *ip, char **ports) {
    uint32_t start = time_us_32();
    for (uint32_t i = 0; i < count; i++)
        fd[i] = -1;
    for (uint32_t i = 0; i < count; i++)
        if ((fd[i] = begin(name, ip, strtoul(ports[i], NULL, 0), false)) < 0)
            return -1;
    for (uint32_t i = 0; i < count; i++) {
        struct pollfd p = {fd[i], POLLOUT, 0};
        if (cyw_poll(&p, 1, 20000) != 1 || p.revents & POLLERR || cyw_nonblock(fd[i], false))
            return -1;
    }
    printf("handshakes %lu ms\n", (time_us_32() - start) / 1000);
    return 0;
}

// Ends them all, with the result and the errno of what was done with them
static int close_together(const int *fd, uint32_t count, int result) {
    int e = errno;
    for (uint32_t i = 0; i < count; i++)
        if (fd[i] >= 0)
            cyw_closesocket(fd[i]);
    errno = e;
    return result;
}

// what: "echo", or "give" for the longest records, which only come
static int exchange_together(const int *fd, uint32_t count, uint32_t bytes, const char *what) {
    uint32_t out[TOGETHER] = {0}, in[TOGETHER] = {0}, done = 0, up = strcmp(what, "give") ? bytes : 0;
    for (uint32_t i = 0; i < count; i++)
        if (ask(fd[i], what, bytes))
            return -1;
    while (done < count)
        for (uint32_t i = 0; i < count; i++) {
            uint32_t k = MIN(up - out[i], BLOCK);
            pattern(block, out[i], k);
            int s = k ? cyw_send(fd[i], block, k, MSG_DONTWAIT) : 0;
            int r = in[i] < bytes ? cyw_recv(fd[i], block, BLOCK, MSG_DONTWAIT) : 0;
            if ((s < 0 || r < 0) && errno != EAGAIN)
                return -1;
            if (r > 0 && !right(block, in[i], r)) {
                errno = EILSEQ;
                return -1;
            }
            out[i] += MAX(s, 0);
            in[i] += MAX(r, 0);
            done += r > 0 && in[i] == bytes;
        }
    return 0;
}

static int together(const char *what, const char *name, const char *ip, uint32_t bytes, char **ports, uint32_t count) {
    int fd[TOGETHER];
    if (!count || count > TOGETHER) {
        errno = EINVAL;
        return -1;
    }
    return close_together(fd, count, open_together(fd, count, name, ip, ports) || exchange_together(fd, count, bytes, what) ? -1 : 0);
}

// The same connections, and each server sends `bytes` in its longest records. The program does not read the first one
// until it has all of the others
static int read_last_first(const int *fd, uint32_t count, uint32_t bytes) {
    for (uint32_t i = 0; i < count; i++)
        if (ask(fd[i], "give", bytes))
            return -1;
    sleep_ms(1000);  // its record is there now
    for (uint32_t i = count; i--;)
        if (receive(fd[i], bytes, 0))
            return -1;
    return 0;
}

static int one_unread(const char *name, const char *ip, uint32_t bytes, char **ports, uint32_t count) {
    int fd[TOGETHER];
    if (count < 2 || count > TOGETHER) {
        errno = EINVAL;
        return -1;
    }
    return close_together(fd, count, open_together(fd, count, name, ip, ports) || read_last_first(fd, count, bytes) ? -1 : 0);
}

// ---- MQTT ---------------------------------------------------------------------------------------

#ifdef CYW_NET_MQTT
static int mqtt(const char *host, uint32_t port, const char *name, uint32_t count) {
    static mqtt_message_t m;
    int fd = mqtt_open(host, port, &(mqtt_options_t){.user = "u", .password = "right", .tls_name = name,
                                                     .tls_verify = verifier.how ? verify : NULL, .tls_arg = verifier.hash});
    if (fd < 0)
        return -1;
    int r = mqtt_subscribe(fd, "test/#", 1);
    for (uint32_t i = 0; i < count && r >= 0; i++) {
        uint32_t size = 4 + i * 37 % 1400;
        pattern(block, i, size);
        r = mqtt_publish(fd, "test/a", block, size, i & 1, false);
        int n = r < 0 ? -1 : mqtt_receive(fd, &m, block, sizeof block);
        if (r >= 0 && (n != (int)size || !right(block, i, size))) {
            printf("message %lu: %d of %lu bytes\n", i, n, size);
            r = -1;
        }
    }
    if (r >= 0)
        r = mqtt_flush(fd);
    if (r >= 0) {  // the broker drops us
        mqtt_publish(fd, "cmd/drop", "", 0, 0, false);
        int e = mqtt_receive(fd, &m, block, sizeof block) < 0 ? errno : 0;
        r = mqtt_reconnect(fd);
        printf("dropped with errno %d, again %d\n", e, r);
    }
    int e = errno;
    cyw_closesocket(fd);
    errno = e;
    return r;
}

#endif

// ---- Commands -----------------------------------------------------------------------------------

static uint32_t from_hex(const char *text, uint8_t *to, uint32_t size) {
    uint32_t n = 0;
    for (unsigned v; n < size && sscanf(text + 2 * n, "%2x", &v) == 1; n++)
        to[n] = v;
    return n;
}

static int join(void) {
    char name[33], password[65], ip[16];
    cyw_net_info_t i;
    read_line(name, sizeof name);
    read_line(password, sizeof password);
    int e = cyw_net_start();
    if (e) {
        printf("%s: %lu bytes, free %lu\n", cyw_strerror(e), cyw_net_chip.total, cyw_wifi_free());
        return -1;
    }
    int r = cyw_net_join(name, password, 30000);
    memset(password, 0, sizeof password);
    if (r || cyw_net_info(&i))
        return -1;
    printf("ip %s, program %lu\n", inet_ntop(AF_INET, &i.ip, ip, sizeof ip), cyw_net_chip.total);
    return 0;
}

static int use_dns(const char *ip) {  // the same address, but names come from this server
    cyw_net_info_t i;
    uint32_t dns;
    if (!inet_pton(AF_INET, ip, &dns) || cyw_net_info(&i))
        return -1;
    return cyw_net_static(i.ip, i.mask, i.gateway, dns);
}

static int command(char *line) {
    static tls_root_t root;
    static uint8_t key[NET_KEY_BYTES];
    char *a[4 + TOGETHER] = {"", "", "", "", "", ""};
    uint32_t n = 0;
    for (char *w = strtok(line, " "); w && n < 4 + TOGETHER; w = strtok(NULL, " "))
        a[n++] = w;
    uint32_t v1 = strtoul(a[1], NULL, 0), v2 = strtoul(a[2], NULL, 0), v3 = strtoul(a[3], NULL, 0);
#define IS(word) !strcmp(a[0], word)
    if (IS("join"))
        return join();
    if (IS("dns"))
        return use_dns(a[1]);
    if (IS("time"))
        return cyw_tls_time(v1);
    if (IS("root")) {
        from_hex(a[1], root.name, sizeof root.name);
        root.bytes = from_hex(a[2], key, sizeof key);
        root.key = key;
        cyw_tls_roots(&root, 1);
        return root.bytes;
    }
    if (IS("roots")) {  // those of the web
        cyw_tls_roots(roots, count_of(roots));
        return 0;
    }
    if (IS("verify")) {  // how hash errno
        verifier.how = v1;
        verifier.refusal = v3;
        return from_hex(a[2], verifier.hash, sizeof verifier.hash);
    }
    if (IS("late"))  // after connect()
        return cyw_tls_on_verify(v1, verify, NULL);
    if (IS("open"))
        return begin(a[1], a[2], v3, true);
    if (IS("one"))
        return one(a[1], a[2], v3);
    if (IS("close"))
        return cyw_closesocket(v1);
    if (IS("shutdown"))
        return cyw_shutdown(v1, SHUT_WR);
    if (IS("listen"))
        return cyw_listen(v1, 1);
    if (IS("name"))
        return cyw_setsockopt(v1, SOL_TLS, TLS_HOSTNAME, a[2], strlen(a[2]));
    if (IS("socket"))
        return cyw_socket(AF_INET, SOCK_STREAM, 0);
    if (IS("echo"))
        return echo(v1, v2);
    if (IS("give"))
        return ask(v1, "give", v2) ? -1 : receive(v1, v2, v3);
    if (IS("take"))
        return upload(v1, v2);
    if (IS("pieces"))
        return pieces(v1, v2);
    if (IS("small"))
        return small(v1, v2);
    if (IS("ask"))
        return ask(v1, a[2], v3);
    if (IS("recv"))
        return cyw_recv(v1, block, BLOCK, 0);
    if (IS("receive"))
        return receive(v1, v2, 0);
    if (IS("peek"))
        return cyw_recv(v1, block, BLOCK, MSG_PEEK | MSG_DONTWAIT);
    if (IS("poll")) {
        struct pollfd p = {v1, POLLIN, 0};
        return cyw_poll(&p, 1, v2) < 0 ? -1 : p.revents;
    }
    if (IS("send"))
        return send_pattern(v1, v2);
    if (IS("beside"))
        return beside(a[1], a[2], v3, strtoul(a[4], NULL, 0));
    if (IS("together"))
        return together("echo", a[1], a[2], v3, a + 4, n - 4);
    if (IS("give_together"))
        return together("give", a[1], a[2], v3, a + 4, n - 4);
    if (IS("one_unread"))
        return one_unread(a[1], a[2], v3, a + 4, n - 4);
#ifdef CYW_NET_MQTT
    if (IS("mqtt"))
        return mqtt(a[1], v2, a[3], strtoul(a[4], NULL, 0));
#endif
#ifdef CYW_NET_HTTP
    if (IS("get")) {
        char agent[64] = "";
        if (*a[2])
            snprintf(agent, sizeof agent, "User-Agent: %s\r\n", a[2]);
        int fd = http_open_verify("GET", a[1], agent, 0, verifier.how ? verify : NULL, verifier.hash);
        int status = fd < 0 ? -1 : http_status(fd, NULL), k = 0;
        uint32_t sum = 0, crc = 0;
        while (status > 0 && (k = cyw_recv(fd, block, BLOCK, 0)) > 0) {
            sum += k;
            crc = crc32(crc, block, k);
        }
        int e = errno;
        if (fd >= 0)
            cyw_closesocket(fd);
        printf("%lu bytes, CRC %08lx\n", sum, crc);
        errno = e;
        return k < 0 ? -1 : status;
    }
    if (IS("request"))
        return http_open("GET", a[1], NULL, 0);
    if (IS("status")) {  // without waiting
        cyw_nonblock(v1, true);
        int status = http_status(v1, NULL);
        cyw_nonblock(v1, false);
        return status;
    }
    if (IS("post")) {  // the server answers with what it got
        int fd = http_open("POST", a[1], NULL, v2), r = -1;
        if (fd >= 0 && !send_pattern(fd, v2) && http_status(fd, NULL) == 200)
            r = receive(fd, v2, 0);
        int e = errno;
        if (fd >= 0)
            cyw_closesocket(fd);
        errno = e;
        return r;
    }
#endif
    if (IS("state")) {
        net_health_t h;
        cyw_net_chip_read_health(&h);
        printf("free %lu stack %lu tls_stack %lu longest_us %lu assert %lu no_room %lu no_send %lu tls_error %lu tls_records %lu\n",
               cyw_wifi_free(), h.stack_left, h.tls_stack_left, h.longest_us, h.lwip_assert, h.no_room, h.no_send, h.tls_error,
               h.tls_records);
        h.longest_us = 0;
        cyw_net_chip_write_health(&h);
        return 0;
    }
    if (IS("tell")) {
        limit_tell();
        return 0;
    }
    errno = ENOSYS;
    return -1;
}

int main(void) {
    static char line[1600];
    stdio_init_all();
    limit_set(LIMIT_S);
    limit_begin();
    for (;;) {
        read_line(line, sizeof line);
        uint32_t start = time_us_32();
        int r = command(line), e = r < 0 ? errno : 0;
        start = time_us_32() - start;
        cyw_print_log();
        printf("= %d %d %lu\n", r, e, start);
    }
}
