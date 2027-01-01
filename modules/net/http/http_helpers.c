// SPDX-License-Identifier: MIT
// Conveniences on the Pico, made of the calls of cyw_http.h and cyw_net.h.
#include <string.h>
#include <strings.h>
#include "cyw_http.h"

static int fail(int e) {
    errno = e;
    return -1;
}

const char *http_header(const http_head_t *head, const char *name) {
    for (const char *p = head->headers; *p;) {
        const char *value = p + strlen(p) + 1;
        if (!strcasecmp(p, name))
            return value;
        p = value + strlen(value) + 1;
    }
    return NULL;
}

static int hex(char c) {
    return c >= '0' && c <= '9'   ? c - '0'
           : c >= 'a' && c <= 'f' ? c - 'a' + 10
           : c >= 'A' && c <= 'F' ? c - 'A' + 10
                                  : -1;
}

int http_form_value(const char *form, const char *name, char *value, size_t size) {
    size_t name_bytes = strlen(name), n = 0;
    while (strncmp(form, name, name_bytes) || form[name_bytes] != '=') {
        form = strchr(form, '&');
        if (!form)
            return fail(ENOENT);
        form++;
    }
    for (form += name_bytes + 1; *form && *form != '&'; form++) {
        char c = *form == '+' ? ' ' : *form;
        if (c == '%') {
            int high = hex(form[1]), low = high < 0 ? -1 : hex(form[2]);
            if (low < 0 || !(high | low))  // a zero byte would end the text early
                return fail(EINVAL);
            c = high << 4 | low;
            form += 2;
        }
        if (n + 1 >= size)
            return fail(EMSGSIZE);
        value[n++] = c;
    }
    if (!size)
        return fail(EMSGSIZE);
    value[n] = 0;
    return n;
}

int http_recv_all(int fd, char *data, size_t size) {
    size_t n = 0;
    while (n < size) {
        int got = cyw_recv(fd, data + n, size - n, 0);
        if (got < 0)
            return -1;
        if (!got) {
            data[n] = 0;
            return n;
        }
        n += got;
    }
    return fail(EMSGSIZE);
}

int http_get(const char *url, char *data, size_t size) {
    int fd = http_open("GET", url, NULL, 0);
    if (fd < 0)
        return -1;
    int status = http_status(fd, NULL);
    if (status >= 0 && http_recv_all(fd, data, size) < 0)
        status = -1;
    int e = errno;
    cyw_closesocket(fd);
    errno = e;
    return status;
}

int http_reply_text(int fd, int status, const char *type, const char *text) {
    size_t bytes = strlen(text);
    if (http_reply(fd, status, type, bytes, NULL))
        return -1;
    return cyw_send(fd, text, bytes, 0) == (int)bytes ? 0 : -1;
}

// ---- Routes -------------------------------------------------------------------------------------

static bool path_fits(const char *route, const char *path) {
    size_t n = strlen(route);
    return n && route[n - 1] == '*' ? !strncmp(route, path, n - 1) : !strcmp(route, path);
}

static bool method_fits(const char *route, const char *method) {
    return !strcmp(route, method) || (!strcmp(route, "GET") && !strcmp(method, "HEAD"));
}

static void refuse(int fd, const http_route_t *routes, size_t count, const char *path) {
    char allow[80] = "Allow: ";
    size_t start = strlen(allow), n = start;
    for (size_t i = 0; i < count; i++) {
        size_t bytes = strlen(routes[i].method);
        if (!path_fits(routes[i].path, path) || n + bytes + 5 > sizeof allow)
            continue;
        if (n > start)
            n = stpcpy(allow + n, ", ") - allow;
        n = stpcpy(allow + n, routes[i].method) - allow;
    }
    strcpy(allow + n, "\r\n");
    http_reply(fd, n > start ? 405 : 404, NULL, 0, n > start ? allow : NULL);
}

int http_serve(int fd, const http_route_t *routes, size_t count) {
    static http_head_t request;
    int r = http_accept(fd, &request);
    if (r < 0)
        return -1;
    size_t i = 0;
    while (i < count && !(path_fits(routes[i].path, request.path) &&
                          method_fits(routes[i].method, request.method)))
        i++;
    if (i < count)
        routes[i].handler(r, &request);
    else
        refuse(r, routes, count, request.path);
    return cyw_closesocket(r);
}
