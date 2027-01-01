// SPDX-License-Identifier: MIT
#include "os.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int prepare(int fd) {
    int on = 1;
    signal(SIGPIPE, SIG_IGN);
    fcntl(fd, F_SETFL, O_NONBLOCK);
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
    return fd;
}

int os_listen(uint16_t *port) {
    struct sockaddr_in a = {
        .sin_family = AF_INET, .sin_port = htons(*port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t bytes = sizeof a;
    int fd = prepare(socket(AF_INET, SOCK_STREAM, 0));
    if (bind(fd, (struct sockaddr *)&a, sizeof a) || listen(fd, 64))
        return OS_BROKEN;
    getsockname(fd, (struct sockaddr *)&a, &bytes);
    *port = ntohs(a.sin_port);
    return fd;
}

int os_accept(int fd) {
    int r = accept(fd, NULL, NULL);
    return r < 0 ? OS_LATER : prepare(r);
}

int os_resolve(const char *host, uint32_t *ip) {
    struct addrinfo hints = {.ai_family = AF_INET, .ai_socktype = SOCK_STREAM}, *found;
    if (getaddrinfo(host, NULL, &hints, &found))
        return OS_BROKEN;
    *ip = ((struct sockaddr_in *)found->ai_addr)->sin_addr.s_addr;
    freeaddrinfo(found);
    return 0;
}

int os_connect(uint32_t ip, uint16_t port) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = ip};
    int fd = prepare(socket(AF_INET, SOCK_STREAM, 0));
    connect(fd, (struct sockaddr *)&a, sizeof a);
    return fd;
}

int os_connected(int fd) {
    struct pollfd p = {fd, POLLOUT, 0};
    int e = 0;
    socklen_t bytes = sizeof e;
    if (poll(&p, 1, 0) < 1)
        return OS_LATER;
    getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &bytes);
    return e == ECONNREFUSED ? OS_REFUSED : e ? OS_BROKEN : 0;
}

static int result(ssize_t n) {
    return n >= 0 ? (int)n : errno == EAGAIN ? OS_LATER : OS_BROKEN;
}

int os_recv(int fd, void *data, uint32_t bytes) {
    return result(recv(fd, data, bytes, 0));
}

int os_send(int fd, const void *data, uint32_t bytes) {
    return result(send(fd, data, bytes, 0));
}

void os_end(int fd) {
    shutdown(fd, SHUT_WR);
}

uint32_t os_unacked(int fd) {
    int n = 0;
#ifdef __APPLE__
    socklen_t bytes = sizeof n;
    getsockopt(fd, SOL_SOCKET, SO_NWRITE, &n, &bytes);
#else
    ioctl(fd, TIOCOUTQ, &n);
#endif
    return n;
}

void os_close(int fd, bool reset) {
    struct linger hard = {1, 0};
    if (reset)
        setsockopt(fd, SOL_SOCKET, SO_LINGER, &hard, sizeof hard);
    close(fd);
}

void os_wait(void) {
    nanosleep(&(struct timespec){0, 1000000}, NULL);
}

uint32_t os_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
