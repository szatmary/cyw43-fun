// SPDX-License-Identifier: MIT
// What tests/http_native.py runs: a server with odd handlers, or a client.
//   program serve [MS]                           MS: the program is busy for so long before each look for a request
//   program fetch METHOD URL HEADERS LENGTH [MS] the body comes from stdin. MS: busy before the look for the reply
//   program get URL SIZE
//   program three URL                            two requests at once and one after them; prints each body after its length
// The client gets a window of so many bytes for packed replies if the environment variable WINDOW is set.
#include <stdio.h>
#include <stdlib.h>
#include "pc.h"
#include <string.h>
#include "cyw_http.h"
#include "driver.h"

// ---- Server -------------------------------------------------------------------------------------

static char data[100000];

static void hello(int fd, const http_head_t *r) {
    http_reply_text(fd, 200, "text/plain", "hello");
}

static void echo(int fd, const http_head_t *r) {
    int n = http_recv_all(fd, data, 5000);
    if (n < 0 && errno == EMSGSIZE) {
        http_reply(fd, 413, NULL, 0, NULL);
    } else if (n >= 0) {
        const char *type = http_header(r, "content-type");
        http_reply(fd, 200, type, n, NULL);
        cyw_send(fd, data, n, 0);
    }
}

static void about(int fd, const http_head_t *r) {  // all that came, as text
    http_reply(fd, 200, "text/plain", -1, "X-One: 1\r\nX-Two:  2\r\n");
    cyw_send(fd, r->method, strlen(r->method), 0);
    cyw_send(fd, " ", 1, 0);
    cyw_send(fd, r->path, strlen(r->path), 0);
    cyw_send(fd, " ", 1, 0);
    cyw_send(fd, r->query, strlen(r->query), 0);
    for (const char *p = r->headers; *p;) {
        for (int i = 0; i < 2; i++, p += strlen(p) + 1) {
            cyw_send(fd, "\n", 1, 0);
            cyw_send(fd, p, strlen(p), 0);
        }
    }
}

static void query(int fd, const http_head_t *r) {
    char value[16];
    int n = http_form_value(r->query, "v", value, sizeof value);
    http_reply_text(fd, 200, NULL,
                    n >= 0            ? value
                    : errno == ENOENT ? "none"
                    : errno == EINVAL ? "bad"
                                      : "long");
}

static void big(int fd, const http_head_t *r) {
    for (size_t i = 0; i < sizeof data; i++)
        data[i] = i * 7 + i / 251;
    http_reply(fd, 200, NULL, *r->query ? -1 : (int32_t)sizeof data, NULL);
    for (size_t at = 0, n;
         at < sizeof data &&
         cyw_send(fd, data + at, n = at + 777 > sizeof data ? sizeof data - at : 777, 0) >= 0;)
        at += n;
}

static void empty(int fd, const http_head_t *r) {
    http_reply(fd, 204, NULL, 0, NULL);
}

static void little(int fd, const http_head_t *r) {  // less than promised
    http_reply(fd, 200, NULL, 10, NULL);
    cyw_send(fd, "short", 5, 0);
}

static void much(int fd, const http_head_t *r) {  // more than promised
    http_reply(fd, 200, NULL, 5, NULL);
    cyw_send(fd, "hello, this is too much", 23, 0);
}

static void nothing(int fd, const http_head_t *r) {}

static void wrong(int fd, const http_head_t *r) {  // all of these must be refused
    bool ok = http_reply(fd, 200, "a\r\nb: c", 0, NULL) < 0 &&
              http_reply(fd, 200, NULL, 0, "X: a\nb\r\n") < 0 &&
              http_reply(fd, 200, NULL, 0, "Content-Length: 5\r\n") < 0 &&
              http_reply(fd, 200, NULL, 0, "X: a") < 0 && http_reply(fd, 99, NULL, 0, NULL) < 0 &&
              http_reply(fd, 204, NULL, 1, NULL) < 0 && http_reply(fd, 200, NULL, -2, NULL) < 0;
    http_reply_text(fd, 200, NULL, ok ? "refused" : "accepted");
    http_reply(fd, 500, NULL, 0, NULL);  // the second one too
}

static void unread(int fd, const http_head_t *r) {  // does not want the body
    http_reply_text(fd, 403, NULL, "no");
}

static const http_route_t routes[] = {
    {"GET", "/hello", hello},   {"POST", "/hello", echo},     {"POST", "/echo", echo},
    {"GET", "/about/*", about}, {"GET", "/query", query},     {"GET", "/big", big},
    {"GET", "/empty", empty},   {"GET", "/little", little},   {"GET", "/much", much},
    {"GET", "/wrong", wrong},   {"GET", "/nothing", nothing}, {"POST", "/unread", unread},
    {"PUT", "/echo", echo},     {"PATCH", "/echo", echo},     {"DELETE", "/echo", echo},
    {"DELETE", "/about/*", about}, {"OPTIONS", "/about/*", about}, {"PROPFIND", "/about/*", about},
};

static int serve(int busy_ms) {
    int fd = http_listen(0);
    printf("%u\n", driver_port);
    fflush(stdout);
    while (driver_busy(busy_ms), !http_serve(fd, routes, sizeof routes / sizeof routes[0]))
        ;
    perror("http_serve");
    return 1;
}

// ---- Client -------------------------------------------------------------------------------------

static int fetch(const char *method, const char *url, const char *headers, int32_t length, int busy_ms) {
    static http_head_t head;
    int n, status;
    int fd = http_open(method, url, headers, length);
    if (fd < 0)
        return perror("http_open"), 1;
    while (length && (n = fread(data, 1, 1000, stdin)) > 0)
        if (cyw_send(fd, data, n, 0) < 0)
            return perror("cyw_send"), 1;
    if (length < 0)
        cyw_shutdown(fd, SHUT_WR);
    if (busy_ms) {
        for (int i = 0; i < 200; i++)  // the request goes out
            driver_events(fd), driver_busy(1);
        driver_busy(busy_ms);
    }
    if ((status = http_status(fd, &head)) < 0)
        return perror("http_status"), 1;
    printf("%d %d\n", status, head.length);
    for (const char *p = head.headers; *p;)
        for (int i = 0; i < 2; i++, p += strlen(p) + 1)
            printf("%s\n", p);
    printf("\n");
    while ((n = cyw_recv(fd, data, 1000, 0)) > 0)
        fwrite(data, 1, n, stdout);
    fflush(stdout);
    if (n < 0)
        return perror("cyw_recv"), 1;
    return cyw_closesocket(fd);
}

static int get(const char *url, size_t size) {
    int status = http_get(url, data, size);
    if (status < 0)
        return perror("http_get"), 1;
    printf("%d %s", status, data);
    return 0;
}

#ifdef CYW_NET_HTTP_GZIP
static int body(int fd) {
    char first[2][300];  // a look at the first bytes does not take them
    if (http_status(fd, NULL) < 0)
        return perror("http_status"), 1;
    int seen = cyw_recv(fd, first[0], sizeof first[0], MSG_PEEK), again = cyw_recv(fd, first[1], 200, MSG_PEEK);
    int n = http_recv_all(fd, data, sizeof data);
    if (n < 0)
        return perror("body"), 1;
    if (seen <= 0 || again != (seen < 200 ? seen : 200) || memcmp(first[0], data, seen) || memcmp(first[1], data, again))
        return fprintf(stderr, "peek: %d %d\n", seen, again), 1;
    printf("%d\n", n);
    fwrite(data, 1, n, stdout);
    return cyw_closesocket(fd);
}

// A body that unpacks to nothing for a long time: each cyw_recv() ends when its 10 ms are over, and the next one goes on.
// Prints how many ended so, then the body
static int limited(const char *url) {
    int fd = http_open("GET", url, "", 0), late = 0, n, all = 0;
    struct timeval limit = {.tv_usec = 10000};
    if (fd < 0 || http_status(fd, NULL) < 0 || cyw_setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit))
        return perror("limited"), 1;
    while ((n = cyw_recv(fd, data + all, 1000, 0)) > 0 || (n < 0 && errno == EAGAIN)) {
        all += n > 0 ? n : 0;
        late += n < 0;
    }
    if (n < 0)
        return perror("cyw_recv"), 1;
    printf("%d\n", late);
    fwrite(data, 1, all, stdout);
    return cyw_closesocket(fd);
}

// Only one request at a time has the window, and nobody takes it away from it
static int three(const char *url, void *window, size_t bytes) {
    int a = http_open("GET", url, "X: a\r\n", 0), b = http_open("GET", url, "X: b\r\n", 0);
    if (a < 0 || b < 0 || !http_unpack_window(NULL, 0) || errno != EBUSY || !http_unpack_window(window, bytes) || errno != EBUSY)
        return perror("three"), 1;
    if (body(b) || !http_unpack_window(NULL, 0) || body(a))
        return 1;
    if (!http_unpack_window(NULL, 1) || errno != EINVAL || !http_unpack_window(window, 0) || errno != EINVAL)
        return perror("arguments"), 1;
    if (http_unpack_window(NULL, 0) || body(http_open("GET", url, "X: c\r\n", 0)) || http_unpack_window(window, bytes))
        return perror("after"), 1;
    return body(http_open("GET", url, "X: d\r\n", 0));
}
#endif

int main(int count, char **args) {
#ifdef CYW_NET_HTTP_GZIP
    size_t bytes = getenv("WINDOW") ? atoi(getenv("WINDOW")) : 0;
    void *window = bytes ? malloc(bytes) : NULL;
    if (http_unpack_window(window, bytes))
        return perror("http_unpack_window"), 1;
    if (count == 3 && !strcmp(args[1], "three"))
        return three(args[2], window, bytes);
    if (count == 3 && !strcmp(args[1], "limited"))
        return limited(args[2]);
#endif
    if (count == 2 && !strcmp(args[1], "serve"))
        return serve(0);
    if (count == 3 && !strcmp(args[1], "serve"))
        return serve(atoi(args[2]));
    if ((count == 6 || count == 7) && !strcmp(args[1], "fetch"))
        return fetch(args[2], args[3], args[4], atoi(args[5]), count == 7 ? atoi(args[6]) : 0);
    if (count == 4 && !strcmp(args[1], "get"))
        return get(args[2], atoi(args[3]));
    return 2;
}
