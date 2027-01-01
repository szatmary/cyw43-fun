// SPDX-License-Identifier: MIT
#include "http_args.h"
#include <errno.h>
#include <string.h>
#include <strings.h>
#include "http_config.h"

static bool is_control(char c) {
    return ((uint8_t)c < ' ' && c != '\t') || c == 127;
}

static size_t host_length(const char *host) {
    return strspn(host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_");
}

int http_url_parse(const char *url, http_url_t *u) {
    bool tls = !strncasecmp(url, "https://", 8);
    if ((!tls && strncasecmp(url, "http://", 7)) || strlen(url) > HTTP_HEAD_MAX)
        return EINVAL;
    const char *host = url + (tls ? 8 : 7), *at = host + host_length(host);
    *u = (http_url_t){.tls = tls, .host = host, .name_bytes = at - host, .port = tls ? 443 : 80};
    if (*at == ':') {
        uint32_t port = 0;
        for (at++; *at >= '0' && *at <= '9' && port <= 65535; at++)
            port = port * 10 + *at - '0';
        if (!port || port > 65535)
            return EINVAL;
        u->port = port;
    }
    u->host_bytes = at - host;
    u->path = at;
    u->path_bytes = strcspn(at, "#");  // what follows stays with the client
    for (int i = 0; i < u->path_bytes; i++)
        if (is_control(at[i]) || at[i] == ' ' || at[i] == '\t')
            return EINVAL;
    return u->name_bytes && (!*at || strchr("/?#", *at)) ? 0 : EINVAL;
}

bool http_value_valid(const char *value) {
    while (*value && !is_control(*value))
        value++;
    return !*value;
}

bool http_lines_have(const char *lines, const char *name) {
    for (; lines && *lines; lines = strchr(lines, '\n') + 1)
        if (!strncasecmp(lines, name, strlen(name)))
            return true;
    return false;
}

bool http_lines_valid(const char *lines) {
    static const char *const ours[] = {
        "Content-Length:", "Transfer-Encoding:", "Connection:", "Host:", "Expect:"};
    static const char token[] =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'*+-.^_`|~";
    while (lines && *lines) {
        size_t name = strspn(lines, token);
        if (!name || lines[name] != ':')
            return false;
        for (size_t i = 0; i < sizeof ours / sizeof ours[0]; i++)
            if (!strncasecmp(lines, ours[i], strlen(ours[i])))
                return false;
        lines += name;
        while (*lines && !is_control(*lines))
            lines++;
        if (lines[0] != '\r' || lines[1] != '\n')
            return false;
        lines += 2;
    }
    return true;
}
