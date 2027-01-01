// SPDX-License-Identifier: MIT
// HTTP on the Pico: checks the texts and hands them to the chip, see ../chip/http.c.
#include <string.h>
#include "../socket.h"
#include "cyw_http.h"
#include "http_args.h"

// The head comes first in the receive ring
static int read_head(int fd, const net_status_t *s, bool request, http_head_t *head) {
    if (!head) {
        net_fds[fd].rx_out += s->head;
        return net_tell(fd);
    }
    if (cyw_recv(fd, head->text, s->head, 0) != (int)s->head)
        return -1;
    const char *p = head->text;
    head->length = s->length;
    head->method = head->path = head->query = NULL;
    if (request) {
        head->method = p;
        head->path = p += strlen(p) + 1;
        head->query = p += strlen(p) + 1;
        p += strlen(p) + 1;
    }
    head->headers = p;
    return 0;
}

static int send_text(int fd, const char *text, uint32_t bytes) {
    return !bytes || cyw_send(fd, text, bytes, 0) == (int)bytes ? 0 : -1;
}

static int close_with(int fd, int e) {
    cyw_closesocket(fd);
    return net_fail(e);
}

// ---- Client -------------------------------------------------------------------------------------

static const char agent[] = "User-Agent: pico-http\r\n";  // some servers refuse requests without one

int http_open(const char *method, const char *url, const char *headers, int32_t length) {
    http_url_t u;
    char name[CYW_NET_NAME];
    net_request_t q = {.length = length};
    uint32_t header_bytes = headers ? strlen(headers) : 0;
    int e = http_url_parse(url, &u);
    if (e || !http_lines_valid(headers) || strlen(method) >= sizeof q.method || length < -1)
        return net_fail(e ? e : EINVAL);
    if (u.tls && !NET_HAS_TLS)
        return net_fail(EPROTONOSUPPORT);
    if (u.name_bytes >= sizeof name)
        return net_fail(ENAMETOOLONG);
    bool no_slash = *u.path != '/';
    uint32_t agent_bytes = http_lines_have(headers, "User-Agent:") ? 0 : strlen(agent);
    if (no_slash + u.path_bytes + u.host_bytes + agent_bytes + header_bytes > CYW_NET_TX_BYTES)
        return net_fail(EMSGSIZE);
    memcpy(name, u.host, u.name_bytes);
    name[u.name_bytes] = 0;
    if (cyw_resolve(name, &q.ip))
        return -1;
    strcpy(q.method, method);
    q.port = u.port;
    q.path = no_slash + u.path_bytes;
    q.host = u.host_bytes;
    q.headers = agent_bytes + header_bytes;
    int fd = cyw_socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    if (u.tls && cyw_setsockopt(fd, SOL_TLS, TLS_HOSTNAME, name, u.name_bytes))
        return close_with(fd, errno);
    int r = 0;
    e = cyw_net_chip_http_request(fd, &q, &r);
    if (net_outcome(e, r) < 0 || send_text(fd, "/", no_slash) || send_text(fd, u.path, u.path_bytes) ||
        send_text(fd, u.host, u.host_bytes) || send_text(fd, agent, agent_bytes) ||
        send_text(fd, headers, header_bytes))
        return close_with(fd, errno);
    return fd;
}

int http_status(int fd, http_head_t *head) {
    if (!net_valid(fd))
        return net_fail(EBADF);
    for (net_wait_t w = net_wait_begin(net_fds[fd].rx_timeout_ms);;) {
        net_status_t s;
        if (net_look(fd, &s))
            return -1;
        if (s.head) {
            int r = 0;
            if (s.state == NET_CONNECTED && cyw_net_chip_http_take(fd, &r))
                return net_fail(EIO);
            return read_head(fd, &s, false, head) ? -1 : (int)s.reply;
        }
        if (s.error || s.state != NET_CONNECTED)
            return net_fail(s.error ? net_errno(s.error) : EINVAL);
        if (net_fds[fd].nonblocking)
            return net_fail(EAGAIN);
        if (net_wait_more(&w, EAGAIN))
            return -1;
    }
}

// ---- Server -------------------------------------------------------------------------------------

int http_listen(uint16_t port) {
    struct sockaddr_in any = {.sin_family = AF_INET, .sin_port = htons(port)};
    int one = 1, r = 0, fd = cyw_socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    if (net_outcome(cyw_net_chip_http_serve(fd, &r), r) < 0 ||
        cyw_setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) ||
        cyw_bind(fd, (const struct sockaddr *)&any, sizeof any) || cyw_listen(fd, CYW_NET_SOCKETS))
        return close_with(fd, errno);
    return fd;
}

int http_accept(int fd, http_head_t *head) {
    net_status_t s;
    int r = cyw_accept(fd, NULL, NULL);
    if (r < 0)
        return -1;
    return net_look(r, &s) || read_head(r, &s, true, head) ? close_with(r, errno) : r;
}

int http_reply(int fd, int status, const char *type, int32_t length, const char *headers) {
    uint32_t type_bytes = type ? strlen(type) : 0, header_bytes = headers ? strlen(headers) : 0;
    if (!net_valid(fd))
        return net_fail(EBADF);
    if (!http_lines_valid(headers) || (type && !http_value_valid(type)))
        return net_fail(EINVAL);
    if (type_bytes + header_bytes > CYW_NET_TX_BYTES)
        return net_fail(EMSGSIZE);
    for (net_wait_t w = net_wait_begin(net_fds[fd].tx_timeout_ms);;) {  // the last reply may still be there
        net_status_t s;
        if (net_look(fd, &s))
            return -1;
        if (s.error || s.state != NET_CONNECTED)
            return net_fail(s.error ? net_errno(s.error) : EPIPE);
        if (type_bytes + header_bytes <= CYW_NET_TX_BYTES - (net_fds[fd].tx_in - s.tx_out))
            break;
        if (net_fds[fd].nonblocking)
            return net_fail(EAGAIN);
        if (net_wait_more(&w, EAGAIN))
            return -1;
    }
    int r = 0, e = cyw_net_chip_http_reply(fd, status, length, type_bytes << 16 | header_bytes, &r);
    if (net_outcome(e, r) < 0)
        return -1;
    return send_text(fd, type, type_bytes) || send_text(fd, headers, header_bytes) ? -1 : 0;
}
