// The functions of pico/sockets/cyw_net.h with the sockets of the PC, so that ops.c also runs without a board
#pragma once
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

typedef struct {
    uint32_t ip, mask, gateway, dns;
    uint8_t mac[6];
    bool up;
} cyw_net_info_t;

static inline int cyw_net_info(cyw_net_info_t *info) {
    memset(info, 0, sizeof *info);
    info->ip = htonl(INADDR_LOOPBACK);
    info->mask = htonl(0xff000000);
    info->up = true;
    return 0;
}

static inline int cyw_nonblock(int fd, bool on) {
    int flags = fcntl(fd, F_GETFL);
    return flags < 0 ? -1 : fcntl(fd, F_SETFL, on ? flags | O_NONBLOCK : flags & ~O_NONBLOCK);
}

static inline int cyw_resolve(const char *name, uint32_t *address) {
    struct addrinfo want = {.ai_family = AF_INET}, *found;
    int e = getaddrinfo(name, NULL, &want, &found);
    if (e) {
        errno = e == EAI_NONAME ? ENOENT : e == EAI_SYSTEM ? errno : EIO;
        return -1;
    }
    *address = ((struct sockaddr_in *)found->ai_addr)->sin_addr.s_addr;
    freeaddrinfo(found);
    return 0;
}

// macOS tries to connect for 75 s, too long for a test
static inline int native_socket(int domain, int type, int protocol) {
    int fd = socket(domain, type, protocol), seconds = 5;
    if (fd >= 0 && type == SOCK_STREAM && setsockopt(fd, IPPROTO_TCP, TCP_CONNECTIONTIMEOUT, &seconds, sizeof seconds)) {
        close(fd);
        return -1;
    }
    return fd;
}
#define socket(domain, type, protocol) native_socket(domain, type, protocol)

// macOS has neither of them. Without MSG_MORE the bytes are the same, only not the packets
#define MSG_MORE 0
static inline int cyw_room(int fd, size_t bytes) {
    int size, waiting;
    socklen_t size_bytes = sizeof size, waiting_bytes = sizeof waiting;
    return getsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, &size_bytes) ||
           getsockopt(fd, SOL_SOCKET, SO_NWRITE, &waiting, &waiting_bytes) ? -1 : size - waiting;
}

// macOS waits in send() in spite of MSG_DONTWAIT
static inline ssize_t native_send(int fd, const void *data, size_t bytes, int flags) {
    int was = fcntl(fd, F_GETFL);
    if (!(flags & MSG_DONTWAIT) || was < 0)
        return send(fd, data, bytes, flags);
    fcntl(fd, F_SETFL, was | O_NONBLOCK);
    ssize_t n = send(fd, data, bytes, flags);
    int error = errno;
    fcntl(fd, F_SETFL, was);
    errno = error;
    return n;
}
#define send(fd, data, bytes, flags) native_send(fd, data, bytes, flags)
