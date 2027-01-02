#include "ops.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include "cyw_net.h"

enum { LINE = 600, WORDS = 40, FDS = 32, SLOT = 1024, DEFAULT_LIMIT = 30, STALL_MS = 20000 };

static uint8_t block[FDS * SLOT];
static uint64_t begin;

// ---- Answers ------------------------------------------------------------------------------------

static unsigned elapsed(void) {
    return platform_us() - begin;
}

static void answer(const char *head, const char *reason, const char *format, va_list values) {
    printf("%s %u %s", head, elapsed(), reason);
    vprintf(format, values);
    printf("\n");
}

void ops_ok(const char *format, ...) {
    va_list v;
    va_start(v, format);
    answer("OK", "", format, v);
    va_end(v);
}

void ops_fail(const char *reason, const char *format, ...) {
    va_list v;
    va_start(v, format);
    answer("FAIL", reason, format, v);
    va_end(v);
}

static const char *errno_name(int e) {
    static const struct {
        int number;
        const char *name;
    } names[] = {
#define NAME(e) {e, #e}
        NAME(EACCES), NAME(EADDRINUSE), NAME(EADDRNOTAVAIL), NAME(EAFNOSUPPORT), NAME(EAGAIN), NAME(EALREADY),
        NAME(EBADF), NAME(ECONNABORTED), NAME(ECONNREFUSED), NAME(ECONNRESET), NAME(EDESTADDRREQ), NAME(EFAULT),
        NAME(EHOSTDOWN), NAME(EHOSTUNREACH), NAME(EINPROGRESS), NAME(EINTR), NAME(EINVAL), NAME(EIO), NAME(EISCONN),
        NAME(EMFILE), NAME(EMSGSIZE), NAME(ENETDOWN), NAME(ENETUNREACH), NAME(ENFILE), NAME(ENOBUFS), NAME(ENOENT),
        NAME(ENOMEM), NAME(ENOPROTOOPT), NAME(ENOSYS), NAME(ENOTCONN), NAME(ENOTSOCK), NAME(EOPNOTSUPP), NAME(EPIPE),
        NAME(EPROTONOSUPPORT), NAME(EPROTOTYPE), NAME(ETIMEDOUT),
#undef NAME
    };
    static char other[16];
    for (size_t i = 0; i < sizeof names / sizeof *names; i++)
        if (names[i].number == e)
            return names[i].name;
    snprintf(other, sizeof other, "errno%d", e);
    return other;
}

void ops_errno(const char *format, ...) {
    va_list v;
    va_start(v, format);
    answer("FAIL", errno_name(errno), format, v);
    va_end(v);
}

void ops_result(int r) {
    if (r < 0)
        ops_errno("");
    else
        ops_ok("%d", r);
}

// ---- Arguments ----------------------------------------------------------------------------------

uint32_t ops_number(const char *text) {
    return strtoul(text, NULL, 0);
}

static int message_flags(const char *letters) {
    return (strchr(letters, 'p') ? MSG_PEEK : 0) | (strchr(letters, 'd') ? MSG_DONTWAIT : 0) | (strchr(letters, 'm') ? MSG_MORE : 0);
}

static bool address(struct sockaddr_in *to, const char *ip, const char *port) {
    memset(to, 0, sizeof *to);
    to->sin_family = AF_INET;
    to->sin_port = htons(ops_number(port));
    return inet_pton(AF_INET, ip, &to->sin_addr) == 1;
}

static const char *ip_text(const struct sockaddr_in *a) {
    static char text[INET_ADDRSTRLEN];
    return inet_ntop(AF_INET, &a->sin_addr, text, sizeof text);
}

static size_t block_size(const char *text) {
    size_t n = ops_number(text);
    return n < sizeof block ? n : sizeof block;
}

// ---- Data ---------------------------------------------------------------------------------------

void ops_pattern(uint8_t *to, size_t bytes, uint32_t seed, uint32_t at) {
    uint32_t word = (at >> 2) * 0x9e3779b1 + seed * 0x85ebca6b;
    for (size_t i = 0; i < bytes; i++, at++) {
        to[i] = word >> 8 * (at & 3);
        if ((at & 3) == 3)
            word += 0x9e3779b1;
    }
}

// How many bytes at the start of `data` are right
static size_t pattern_length(const uint8_t *data, size_t bytes, uint32_t seed, uint32_t at) {
    uint32_t word = (at >> 2) * 0x9e3779b1 + seed * 0x85ebca6b;
    for (size_t i = 0; i < bytes; i++, at++) {
        if (data[i] != (uint8_t)(word >> 8 * (at & 3)))
            return i;
        if ((at & 3) == 3)
            word += 0x9e3779b1;
    }
    return bytes;
}

uint32_t ops_crc32(const uint8_t *data, size_t bytes) {
    uint32_t crc = ~0u;
    while (bytes--) {
        crc ^= *data++;
        for (int i = 0; i < 8; i++)
            crc = crc >> 1 ^ (crc & 1 ? 0xedb88320 : 0);
    }
    return ~crc;
}

static bool send_all(int fd, const uint8_t *data, size_t bytes) {
    for (size_t at = 0; at < bytes;) {
        int n = send(fd, data + at, bytes - at, 0);
        if (n < 0)
            return false;
        at += n;
    }
    return true;
}

// ---- Commands for one socket call ---------------------------------------------------------------

static void do_echo_text(char **a, int n) {
    ops_ok("%s", a[0]);
}

static void do_socket(char **a, int n) {
    ops_result(socket(AF_INET, strcmp(a[0], "udp") ? SOCK_STREAM : SOCK_DGRAM, 0));
}

static void do_bind(char **a, int n) {
    struct sockaddr_in to;
    if (!address(&to, a[1], a[2]))
        ops_fail("USAGE", " address");
    else
        ops_result(bind(ops_number(a[0]), (struct sockaddr *)&to, sizeof to));
}

static void do_listen(char **a, int n) {
    ops_result(listen(ops_number(a[0]), ops_number(a[1])));
}

static void do_accept(char **a, int n) {
    struct sockaddr_in from;
    socklen_t size = sizeof from;
    int fd = accept(ops_number(a[0]), (struct sockaddr *)&from, &size);
    if (fd < 0)
        ops_errno("");
    else
        ops_ok("%d %s %u", fd, ip_text(&from), ntohs(from.sin_port));
}

static void do_connect(char **a, int n) {
    struct sockaddr_in to;
    if (!address(&to, a[1], a[2]))
        ops_fail("USAGE", " address");
    else
        ops_result(connect(ops_number(a[0]), (struct sockaddr *)&to, sizeof to));
}

static void do_send(char **a, int n) {  // fd bytes seed [dm]
    size_t bytes = block_size(a[1]);
    ops_pattern(block, bytes, ops_number(a[2]), 0);
    ops_result(send(ops_number(a[0]), block, bytes, n > 3 ? message_flags(a[3]) : 0));
}

static void do_pieces(char **a, int n) {  // fd seed bytes ...   one message, written in these pieces
    for (int i = 2, at = 0, r; i < n; i++, at += r) {
        size_t bytes = block_size(a[i]);
        ops_pattern(block, bytes, ops_number(a[1]), at);
        r = send(ops_number(a[0]), block, bytes, i < n - 1 ? MSG_MORE : 0);
        if (r != (int)bytes) {
            ops_errno(" piece %d gave %d", i - 2, r);
            return;
        }
    }
    ops_ok("");
}

static void do_room(char **a, int n) {  // fd bytes
    ops_result(cyw_room(ops_number(a[0]), ops_number(a[1])));
}

static void do_recv(char **a, int n) {  // fd bytes [pd]
    int r = recv(ops_number(a[0]), block, block_size(a[1]), n > 2 ? message_flags(a[2]) : 0);
    if (r < 0)
        ops_errno("");
    else
        ops_ok("%d %08lx", r, (unsigned long)ops_crc32(block, r));
}

// Data of the PC itself, as hexadecimal digits
static void do_say(char **a, int n) {  // fd digits [ip port]
    struct sockaddr_in to;
    size_t bytes = strlen(a[1]) / 2;
    for (size_t i = 0; i < bytes; i++) {
        char digits[3] = {a[1][2 * i], a[1][2 * i + 1]};
        block[i] = strtoul(digits, NULL, 16);
    }
    if (n < 4)
        ops_result(send_all(ops_number(a[0]), block, bytes) ? (int)bytes : -1);
    else if (address(&to, a[2], a[3]))
        ops_result(sendto(ops_number(a[0]), block, bytes, 0, (struct sockaddr *)&to, sizeof to));
    else
        ops_fail("USAGE", " address");
}

static void do_hear(char **a, int n) {  // fd
    static char text[2 * SLOT + 1];
    int r = recv(ops_number(a[0]), block, SLOT, 0);
    if (r < 0) {
        ops_errno("");
        return;
    }
    text[0] = 0;
    for (int i = 0; i < r; i++)
        snprintf(text + 2 * i, 3, "%02x", block[i]);
    ops_ok("%d %s", r, text);
}

static void do_sendto(char **a, int n) {  // fd ip port bytes seed
    struct sockaddr_in to;
    size_t bytes = block_size(a[3]);
    if (!address(&to, a[1], a[2])) {
        ops_fail("USAGE", " address");
        return;
    }
    ops_pattern(block, bytes, ops_number(a[4]), 0);
    ops_result(sendto(ops_number(a[0]), block, bytes, 0, (struct sockaddr *)&to, sizeof to));
}

static void do_recvfrom(char **a, int n) {  // fd bytes [pd]
    struct sockaddr_in from;
    socklen_t size = sizeof from;
    int flags = n > 2 ? message_flags(a[2]) : 0;
    int r = recvfrom(ops_number(a[0]), block, block_size(a[1]), flags, (struct sockaddr *)&from, &size);
    if (r < 0)
        ops_errno("");
    else
        ops_ok("%d %08lx %s %u", r, (unsigned long)ops_crc32(block, r), ip_text(&from), ntohs(from.sin_port));
}

static void do_shutdown(char **a, int n) {  // fd r|w|rw
    ops_result(shutdown(ops_number(a[0]), !strcmp(a[1], "r") ? SHUT_RD : !strcmp(a[1], "w") ? SHUT_WR : SHUT_RDWR));
}

static void do_close(char **a, int n) {
    ops_result(close(ops_number(a[0])));
}

static void do_nonblock(char **a, int n) {
    ops_result(cyw_nonblock(ops_number(a[0]), ops_number(a[1])));
}

static void do_timeout(char **a, int n) {  // fd r|w ms
    uint32_t ms = ops_number(a[2]);
    struct timeval t = {.tv_sec = ms / 1000, .tv_usec = ms % 1000 * 1000};
    ops_result(setsockopt(ops_number(a[0]), SOL_SOCKET, *a[1] == 'r' ? SO_RCVTIMEO : SO_SNDTIMEO, &t, sizeof t));
}

static const struct {
    const char *name;
    int level, option;
} options[] = {
    {"reuse", SOL_SOCKET, SO_REUSEADDR},
    {"keepalive", SOL_SOCKET, SO_KEEPALIVE},
    {"broadcast", SOL_SOCKET, SO_BROADCAST},
    {"nodelay", IPPROTO_TCP, TCP_NODELAY},
    {"room", SOL_SOCKET, SO_SNDLOWAT},
};

static void do_option(char **a, int n) {  // fd name [value]
    for (size_t i = 0; i < sizeof options / sizeof *options; i++) {
        if (strcmp(a[1], options[i].name))
            continue;
        int value = n > 2 ? (int)ops_number(a[2]) : 0;
        socklen_t size = sizeof value;
        if (n > 2)
            ops_result(setsockopt(ops_number(a[0]), options[i].level, options[i].option, &value, size));
        else if (getsockopt(ops_number(a[0]), options[i].level, options[i].option, &value, &size) < 0)
            ops_errno("");
        else
            ops_ok("%d", value != 0);
        return;
    }
    ops_fail("USAGE", " option");
}

static void do_error(char **a, int n) {  // SO_ERROR
    int value = 0;
    socklen_t size = sizeof value;
    if (getsockopt(ops_number(a[0]), SOL_SOCKET, SO_ERROR, &value, &size) < 0)
        ops_errno("");
    else
        ops_ok("%s", value ? errno_name(value) : "0");
}

static void print_name(int r, const struct sockaddr_in *at) {
    if (r < 0)
        ops_errno("");
    else
        ops_ok("%s %u", ip_text(at), ntohs(at->sin_port));
}

static void do_sockname(char **a, int n) {
    struct sockaddr_in at;
    socklen_t size = sizeof at;
    int r = getsockname(ops_number(a[0]), (struct sockaddr *)&at, &size);
    print_name(r, &at);
}

static void do_peername(char **a, int n) {
    struct sockaddr_in at;
    socklen_t size = sizeof at;
    int r = getpeername(ops_number(a[0]), (struct sockaddr *)&at, &size);
    print_name(r, &at);
}

static void do_poll(char **a, int n) {  // ms fd:events ...   the answer has the number and fd:events
    struct pollfd p[FDS];
    int count = n - 1;
    if (count > FDS) {
        ops_fail("USAGE", " too many sockets");
        return;
    }
    for (int i = 0; i < count; i++) {
        char *events;
        p[i].fd = strtol(a[i + 1], &events, 0);
        p[i].events = strtol(events + 1, NULL, 0);
        p[i].revents = -1;  // poll() has to write it
    }
    int r = poll(p, count, strtol(a[0], NULL, 0));
    if (r < 0) {
        ops_errno("");
        return;
    }
    char text[FDS * 12] = "";
    for (int i = 0, at = 0; i < count; i++)
        at += snprintf(text + at, sizeof text - at, " %d:%d", p[i].fd, p[i].revents);
    ops_ok("%d%s", r, text);
}

static void do_resolve(char **a, int n) {
    struct sockaddr_in at;
    uint32_t ip;
    if (cyw_resolve(a[0], &ip) < 0) {
        ops_errno("");
        return;
    }
    at.sin_addr.s_addr = ip;
    ops_ok("%s", ip_text(&at));
}

static void do_info(char **a, int n) {
    cyw_net_info_t i;
    if (cyw_net_info(&i) < 0) {
        ops_errno("");
        return;
    }
    char text[4][INET_ADDRSTRLEN];
    const uint32_t *ip[4] = {&i.ip, &i.mask, &i.gateway, &i.dns};
    for (int k = 0; k < 4; k++)
        inet_ntop(AF_INET, ip[k], text[k], sizeof text[k]);
    ops_ok("up=%d ip=%s mask=%s gateway=%s dns=%s", i.up, text[0], text[1], text[2], text[3]);
}

// ---- Commands that move a lot of data -----------------------------------------------------------

static void do_push(char **a, int n) {  // fd bytes seed chunk
    uint32_t total = ops_number(a[1]), at = 0;
    size_t chunk = block_size(a[3]);
    while (at < total) {
        size_t some = total - at < chunk ? total - at : chunk;
        ops_pattern(block, some, ops_number(a[2]), at);
        if (!send_all(ops_number(a[0]), block, some)) {
            ops_errno(" at %lu", (unsigned long)at);
            return;
        }
        at += some;
    }
    ops_ok("%lu", (unsigned long)at);
}

static void do_pull(char **a, int n) {  // fd bytes seed chunk [ms to wait after each]
    uint32_t total = ops_number(a[1]), at = 0;
    size_t chunk = block_size(a[3]);
    while (at < total) {
        int r = recv(ops_number(a[0]), block, total - at < chunk ? total - at : chunk, 0);
        if (r < 0) {
            ops_errno(" at %lu", (unsigned long)at);
            return;
        }
        if (!r) {
            ops_fail("EOF", " at %lu", (unsigned long)at);
            return;
        }
        size_t right = pattern_length(block, r, ops_number(a[2]), at);
        at += right;
        if (right < (size_t)r) {
            ops_fail("DATA", " at %lu", (unsigned long)at);
            return;
        }
        if (n > 4)
            platform_wait_ms(ops_number(a[4]));
    }
    ops_ok("%lu", (unsigned long)at);
}

// Sends without waiting until nothing more fits
static void do_fill(char **a, int n) {  // fd seed chunk
    size_t chunk = block_size(a[2]);
    for (uint32_t at = 0;;) {
        ops_pattern(block, chunk, ops_number(a[1]), at);
        int r = send(ops_number(a[0]), block, chunk, MSG_DONTWAIT);
        if (r < 0) {
            if (errno == EAGAIN)
                ops_ok("%lu", (unsigned long)at);
            else
                ops_errno(" at %lu", (unsigned long)at);
            return;
        }
        at += r;
    }
}

// Both directions at once in one loop, with the same bytes each way
static void do_duplex(char **a, int n) {  // fd bytes seed chunk
    int fd = ops_number(a[0]);
    uint32_t total = ops_number(a[1]), seed = ops_number(a[2]), sent = 0, got = 0;
    size_t chunk = block_size(a[3]);
    while (sent < total || got < total) {
        struct pollfd p = {.fd = fd, .events = (sent < total ? POLLOUT : 0) | (got < total ? POLLIN : 0)};
        int r = poll(&p, 1, STALL_MS);
        if (!r) {
            ops_fail("STALL", " sent %lu received %lu", (unsigned long)sent, (unsigned long)got);
            return;
        }
        if (r > 0 && p.revents & POLLOUT) {
            size_t some = total - sent < chunk ? total - sent : chunk;
            ops_pattern(block, some, seed, sent);
            r = send(fd, block, some, MSG_DONTWAIT);
            sent += r > 0 ? r : 0;
        } else if (r > 0) {
            r = recv(fd, block, total - got < chunk ? total - got : chunk, MSG_DONTWAIT);
            if (!r) {
                ops_fail("EOF", " sent %lu received %lu", (unsigned long)sent, (unsigned long)got);
                return;
            }
            size_t right = r > 0 ? pattern_length(block, r, seed, got) : 0;
            got += right;
            if (r > 0 && right < (size_t)r) {
                ops_fail("DATA", " at %lu", (unsigned long)got);
                return;
            }
        }
        if (r < 0 && errno != EAGAIN) {
            ops_errno(" sent %lu received %lu", (unsigned long)sent, (unsigned long)got);
            return;
        }
    }
    ops_ok("%lu", (unsigned long)total);
}

// Returns what it receives until the other side ends
static void do_echo(char **a, int n) {  // fd chunk
    int fd = ops_number(a[0]);
    size_t chunk = block_size(a[1]);
    for (uint32_t total = 0;;) {
        int r = recv(fd, block, chunk, 0);
        if (!r) {
            ops_ok("%lu", (unsigned long)total);
            return;
        }
        if (r < 0 || !send_all(fd, block, r)) {
            ops_errno(" at %lu", (unsigned long)total);
            return;
        }
        total += r;
    }
}

typedef struct {
    int fd;
    uint16_t at, end;  // bytes in its part of block[] that have to go back
} client_t;

// One step of a connection of do_serve(). Returns the bytes received, 0 after the end, -1 on an error
static int serve_client(client_t *c, uint8_t *buffer, bool *ended) {
    int r;
    if (c->at < c->end) {
        r = send(c->fd, buffer + c->at, c->end - c->at, MSG_DONTWAIT);
        c->at += r > 0 ? r : 0;
        return r < 0 && errno != EAGAIN ? -1 : 0;
    }
    r = recv(c->fd, buffer, SLOT, MSG_DONTWAIT);
    if (r < 0)
        return errno == EAGAIN ? 0 : -1;
    c->at = 0;
    c->end = r;
    *ended = !r;
    return r;
}

// An echo server for many connections with one poll(), until `connections` have come and ended
static void do_serve(char **a, int n) {  // fd connections
    static client_t clients[FDS - 1];
    int listener = ops_number(a[0]), open = 0, most = 0;
    uint32_t left = ops_number(a[1]), bytes = 0, errors = 0;
    while (left || open) {
        struct pollfd p[FDS];
        for (int i = 0; i < open; i++)
            p[i] = (struct pollfd){.fd = clients[i].fd, .events = clients[i].at < clients[i].end ? POLLOUT : POLLIN};
        p[open] = (struct pollfd){.fd = listener, .events = POLLIN};
        bool room = left && open < FDS - 1;
        int r = poll(p, open + room, STALL_MS);
        if (r < 0) {
            ops_errno(" poll");
            break;
        }
        if (!r) {
            ops_fail("STALL", " open %d left %lu", open, (unsigned long)left);
            break;
        }
        if (room && p[open].revents) {
            int fd = accept(listener, NULL, NULL);
            if (fd < 0) {
                ops_errno(" accept");
                break;
            }
            clients[open] = (client_t){.fd = fd};
            p[open++].revents = 0;
            left--;
            most = open > most ? open : most;
        }
        for (int i = open - 1; i >= 0; i--) {  // downwards: the last one takes the place of one that ended
            if (!p[i].revents)
                continue;
            bool ended = false;
            r = serve_client(&clients[i], block + i * SLOT, &ended);
            bytes += r > 0 ? r : 0;
            errors += r < 0;
            if (r >= 0 && !ended)
                continue;
            close(clients[i].fd);
            open--;
            clients[i] = clients[open];
            memmove(block + i * SLOT, block + open * SLOT, SLOT);
        }
    }
    if (!left && !open)
        ops_ok("%lu errors=%lu most=%d", (unsigned long)bytes, (unsigned long)errors, most);
    while (open)
        close(clients[--open].fd);
}

// Returns datagrams to their senders
static void do_udp_echo(char **a, int n) {  // fd count ms: ends after this many, or this long without one
    int fd = ops_number(a[0]);
    uint32_t count = ops_number(a[1]), done = 0;
    while (done < count) {
        struct pollfd p = {.fd = fd, .events = POLLIN};
        int r = poll(&p, 1, ops_number(a[2]));
        if (!r)
            break;
        struct sockaddr_in from;
        socklen_t size = sizeof from;
        if (r > 0)
            r = recvfrom(fd, block, sizeof block, 0, (struct sockaddr *)&from, &size);
        if (r < 0 || sendto(fd, block, r, 0, (struct sockaddr *)&from, size) != r) {
            ops_errno(" after %lu", (unsigned long)done);
            return;
        }
        done++;
    }
    ops_ok("%lu", (unsigned long)done);
}

// Round trips to an echo server, each after the one before
static void do_ping(char **a, int n) {  // fd rounds bytes
    int fd = ops_number(a[0]);
    uint32_t rounds = ops_number(a[1]), least = ~0u, most = 0;
    uint64_t sum = 0;
    size_t bytes = block_size(a[2]);
    for (uint32_t i = 0; i < rounds; i++) {
        ops_pattern(block, bytes, i, 0);
        uint64_t t = platform_us();
        if (!send_all(fd, block, bytes)) {
            ops_errno(" round %lu", (unsigned long)i);
            return;
        }
        for (size_t at = 0; at < bytes;) {
            int r = recv(fd, block + at, bytes - at, 0);
            if (r <= 0) {
                if (r)
                    ops_errno(" round %lu", (unsigned long)i);
                else
                    ops_fail("EOF", " round %lu", (unsigned long)i);
                return;
            }
            at += r;
        }
        uint32_t took = platform_us() - t;
        if (pattern_length(block, bytes, i, 0) < bytes) {
            ops_fail("DATA", " round %lu", (unsigned long)i);
            return;
        }
        sum += took;
        least = took < least ? took : least;
        most = took > most ? took : most;
    }
    ops_ok("min=%lu mean=%lu max=%lu", (unsigned long)least, (unsigned long)(sum / rounds), (unsigned long)most);
}

// The same with datagrams, which may get lost. An answer after its time is late, and not taken for that of a later round
static void do_udp_ping(char **a, int n) {  // fd rounds bytes ms
    int fd = ops_number(a[0]);
    uint32_t rounds = ops_number(a[1]), limit = ops_number(a[3]) * 1000, good = 0, late = 0, most = 0, last = 0;
    uint64_t sum = 0;
    size_t bytes = block_size(a[2]);
    for (uint32_t i = 0; i < rounds; i++) {
        ops_pattern(block, bytes, i, 0);
        uint64_t t = platform_us();
        uint32_t took = 0, before = good;
        if (!send_all(fd, block, bytes)) {
            ops_errno(" round %lu", (unsigned long)i);
            return;
        }
        while (good == before && (took = platform_us() - t) < limit) {
            struct pollfd p = {.fd = fd, .events = POLLIN};
            int r = poll(&p, 1, (limit - took) / 1000 + 1);
            if (r > 0)
                r = recv(fd, block, sizeof block, 0);
            if (r < 0) {
                ops_errno(" round %lu", (unsigned long)i);
                return;
            }
            took = platform_us() - t;
            if (r == (int)bytes && pattern_length(block, bytes, i, 0) == bytes) {
                good++, sum += took;
                most = took > most ? took : most;
            } else
                late += r > 0;
        }
        if (good == before)
            last = i;
    }
    ops_ok("lost=%lu last_lost=%lu late=%lu mean=%lu max=%lu", (unsigned long)(rounds - good), (unsigned long)last,
           (unsigned long)late, (unsigned long)(good ? sum / good : 0), (unsigned long)most);
}

// A whole life of a connection. The other side returns the byte; if it is odd, it also ends first
static bool cycle(const struct sockaddr_in *to, uint8_t id) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    uint8_t back = ~id;
    if (fd < 0)
        return false;
    bool good = connect(fd, (const struct sockaddr *)to, sizeof *to) == 0 && send(fd, &id, 1, 0) == 1 &&
                recv(fd, &back, 1, 0) == 1 && (!(id & 1) || recv(fd, &back, 1, 0) == 0);
    int error = errno;
    close(fd);
    errno = error;
    return good && back == id;
}

static void do_cycles(char **a, int n) {  // ip port count
    struct sockaddr_in to;
    if (!address(&to, a[0], a[1])) {
        ops_fail("USAGE", " address");
        return;
    }
    uint32_t count = ops_number(a[2]);
    for (uint32_t i = 0; i < count; i++) {
        errno = 0;
        if (!cycle(&to, i)) {
            ops_errno(" cycle %lu", (unsigned long)i);
            return;
        }
    }
    ops_ok("%lu", (unsigned long)count);
}

// ---- Command line -------------------------------------------------------------------------------

static const command_t commands[] = {
    {"text", 1, do_echo_text},
    {"socket", 1, do_socket},
    {"bind", 3, do_bind},
    {"listen", 2, do_listen},
    {"accept", 1, do_accept},
    {"connect", 3, do_connect},
    {"send", 3, do_send},
    {"pieces", 3, do_pieces},
    {"room", 2, do_room},
    {"recv", 2, do_recv},
    {"say", 2, do_say},
    {"hear", 1, do_hear},
    {"sendto", 5, do_sendto},
    {"recvfrom", 2, do_recvfrom},
    {"shutdown", 2, do_shutdown},
    {"close", 1, do_close},
    {"nonblock", 2, do_nonblock},
    {"timeout", 3, do_timeout},
    {"option", 2, do_option},
    {"error", 1, do_error},
    {"sockname", 1, do_sockname},
    {"peername", 1, do_peername},
    {"poll", 1, do_poll},
    {"resolve", 1, do_resolve},
    {"info", 0, do_info},
    {"push", 4, do_push},
    {"pull", 4, do_pull},
    {"fill", 3, do_fill},
    {"duplex", 4, do_duplex},
    {"echo", 2, do_echo},
    {"serve", 2, do_serve},
    {"udp_echo", 3, do_udp_echo},
    {"ping", 3, do_ping},
    {"udp_ping", 4, do_udp_ping},
    {"cycles", 3, do_cycles},
    {NULL, 0, NULL},
};

static const command_t *find(const command_t *list, const char *name) {
    while (list->name && strcmp(list->name, name))
        list++;
    return list->name ? list : NULL;
}

static void run_command(const command_t *c, char **argument, int count) {
    if (!c || count < c->arguments)
        ops_fail("USAGE", " %s", c ? "arguments" : "command");
    else
        c->run(argument, count);
}

void ops_choose(const command_t *list, char **word, int count) {
    run_command(find(list, word[0]), word + 1, count - 1);
}

static void run_line(char *line) {
    char *word[WORDS];
    int count = 0;
    for (char *w = strtok(line, " "); w && count < WORDS; w = strtok(NULL, " "))
        word[count++] = w;
    bool limited = count && word[0][0] >= '0' && word[0][0] <= '9';
    char **first = word + limited;
    count -= limited;
    if (count <= 0) {
        ops_fail("USAGE", " no command");
        return;
    }
    const command_t *c = find(commands, first[0]);
    if (!c)
        c = find(platform_commands, first[0]);
    platform_limit(limited ? ops_number(word[0]) : DEFAULT_LIMIT);
    run_command(c, first + 1, count - 1);
}

void ops_run(void) {
    static char line[LINE];
    for (;;) {
        bool whole = platform_read_line(line, sizeof line);
        begin = platform_us();
        if (whole)
            run_line(line);
        else
            ops_fail("USAGE", " line too long");
    }
}
