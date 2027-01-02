// SPDX-License-Identifier: MIT
// BSD sockets whose TCP/IP stack (lwIP) runs in the Wi-Fi chip, next to its firmware. The Pico has no
// network stack: it moves bytes to and from ring buffers in the chip.
//
// Functions return -1 and set errno on failure, as in POSIX. Call them from one core and not from
// interrupts. Nothing runs in the background on the Pico; blocking calls poll the chip.
#pragma once
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/time.h>  // struct timeval
#include <time.h>      // struct timespec
#ifdef __cplusplus
extern "C" {
#endif

// ---- Network ------------------------------------------------------------------------------------

// Starts the chip and the stack. Returns 0, or an error of cyw_err_t (cyw_strerror() has its text).
int cyw_net_start(void);
// Joins a network and waits for an address from DHCP. password NULL or "" = open network. 64 hexadecimal digits are the
// finished WPA2 key of the network (PBKDF2 of name and password). With CYW_NET_BARE a network with WPA3 is joined with that, also if it
// offers WPA2 as well. Not with a finished key, which is for WPA2 only.
// Tries again until the time is over, except with a wrong password. Leaves the network before, also if it is the same.
// 0, or -1 with errno EINVAL (a name has 1 to 32 bytes, a password 8 to 63 characters or those 64 digits),
// EACCES (wrong password), ENOENT (no such network), ETIMEDOUT, EOPNOTSUPP (only with CYW_NET_BARE: the network is open, has
// only WPA3 and the key is a finished one, or offers only WPA2 after it was joined with WPA3),
// ENETDOWN (before cyw_net_start())
int cyw_net_join(const char *ssid, const char *password, uint32_t timeout_ms);
void cyw_net_leave(void);

typedef struct {
    uint32_t ip, mask, gateway, dns;  // network byte order
    uint8_t mac[6];
    bool up;  // joined, and there is an address
} cyw_net_info_t;
int cyw_net_info(cyw_net_info_t *info);
// A fixed address instead of DHCP, in network byte order. ip 0 = DHCP again. Before cyw_net_join(), or later: then it
// takes effect at once
int cyw_net_static(uint32_t ip, uint32_t mask, uint32_t gateway, uint32_t dns);
// The LED of the board, which is a pin of the Wi-Fi chip. After cyw_net_start()
void cyw_net_led(bool on);

// ---- Sockets ------------------------------------------------------------------------------------

enum { AF_UNSPEC = 0, AF_INET = 2 };
enum { SOCK_STREAM = 1, SOCK_DGRAM = 2 };
enum { IPPROTO_IP = 0, IPPROTO_TCP = 6, IPPROTO_UDP = 17 };
enum { SOL_SOCKET = 0xfff, SOL_TLS = 282 };
enum { SO_REUSEADDR = 4, SO_KEEPALIVE = 8, SO_BROADCAST = 0x20, SO_SNDLOWAT = 0x1003, SO_SNDTIMEO = 0x1005, SO_RCVTIMEO = 0x1006,
       SO_ERROR = 0x1007 };
enum { TCP_NODELAY = 1 };
enum { TLS_HOSTNAME = 2 };  // the connection uses TLS, and the certificate must be for this name. See tls/cyw_tls.h
enum { SHUT_RD, SHUT_WR, SHUT_RDWR };
enum { MSG_PEEK = 1, MSG_DONTWAIT = 8, MSG_MORE = 16 };
#define INADDR_ANY       0u
#define INADDR_BROADCAST 0xffffffffu
#define INET_ADDRSTRLEN  16

typedef uint32_t socklen_t;
typedef uint16_t in_port_t;
typedef uint32_t in_addr_t;
typedef uint16_t sa_family_t;
struct in_addr { in_addr_t s_addr; };
struct sockaddr { sa_family_t sa_family; char sa_data[14]; };
struct sockaddr_in {
    sa_family_t sin_family;
    in_port_t sin_port;       // network byte order
    struct in_addr sin_addr;
    char sin_zero[8];
};
struct pollfd { int fd; short events, revents; };
enum { POLLIN = 1, POLLOUT = 4, POLLERR = 8, POLLHUP = 16, POLLNVAL = 32 };

static inline uint16_t htons(uint16_t v) { return __builtin_bswap16(v); }
static inline uint16_t ntohs(uint16_t v) { return __builtin_bswap16(v); }
static inline uint32_t htonl(uint32_t v) { return __builtin_bswap32(v); }
static inline uint32_t ntohl(uint32_t v) { return __builtin_bswap32(v); }

// errno as in POSIX. Worth knowing:
//   ENFILE       all CYW_NET_SOCKETS are in use
//   EMSGSIZE     a datagram over 1472 bytes: nothing is sent in fragments
//   EINPROGRESS  cyw_connect() was not done within SO_SNDTIMEO. It goes on: cyw_poll() for POLLOUT, then SO_ERROR
//   EIO          the program in the chip has crashed or does not answer, cyw_print_log() tells more
int cyw_socket(int domain, int type, int protocol);
int cyw_bind(int fd, const struct sockaddr *address, socklen_t bytes);
// Each connection needs a socket, also before accept(). While none is free, new ones get no answer and the other side
// asks again, but not for ever: macOS gives up after about 11 s
int cyw_listen(int fd, int backlog);
int cyw_accept(int fd, struct sockaddr *address, socklen_t *bytes);
int cyw_connect(int fd, const struct sockaddr *address, socklen_t bytes);
// The bytes go straight into the chip, there is no buffer for them on the Pico. With MSG_MORE they wait there for the rest,
// so a message can be written in pieces and goes out as if it were one: until a send without it (0 bytes do too),
// cyw_shutdown() or cyw_closesocket(). Only full packets go before. TCP only, else EOPNOTSUPP
int cyw_send(int fd, const void *data, size_t bytes, int flags);
// So many bytes cyw_send() takes now without waiting, TCP only. If that is less than `bytes`, it asks the chip for more: ask
// again, or set SO_SNDLOWAT to `bytes`, and cyw_poll() waits for POLLOUT until they fit at once
int cyw_room(int fd, size_t bytes);
int cyw_recv(int fd, void *data, size_t bytes, int flags);  // 0 = the other side has ended
int cyw_sendto(int fd, const void *data, size_t bytes, int flags, const struct sockaddr *to, socklen_t to_bytes);
int cyw_recvfrom(int fd, void *data, size_t bytes, int flags, struct sockaddr *from, socklen_t *from_bytes);
int cyw_shutdown(int fd, int how);
int cyw_closesocket(int fd);
int cyw_setsockopt(int fd, int level, int option, const void *value, socklen_t bytes);  // timeouts: struct timeval
int cyw_getsockopt(int fd, int level, int option, void *value, socklen_t *bytes);
int cyw_getsockname(int fd, struct sockaddr *address, socklen_t *bytes);
int cyw_getpeername(int fd, struct sockaddr *address, socklen_t *bytes);
int cyw_nonblock(int fd, bool on);  // in place of fcntl(fd, F_SETFL, O_NONBLOCK)
int cyw_poll(struct pollfd *fds, uint32_t count, int timeout_ms);
// For a program that does not want to wait in a call. If cyw_poll() with timeout_ms 0 has returned 0, f is called once when
// that may have changed, from an interrupt: it may set a flag or wake a task, and not call anything here. Call cyw_poll()
// every second all the same, for the Wi-Fi. f NULL = no more. Only with CYW_NET_TIGHT and CYW_NET_BARE, else EOPNOTSUPP
int cyw_net_on_ready(void (*f)(void *context), void *context);
// IPv4 address of a name, in network byte order. Names with .local are asked from all devices in the network.
// errno ENOENT = no such name, ETIMEDOUT = no answer from the server
int cyw_resolve(const char *name, uint32_t *address);
// Pings a host: address in network byte order, and *us gets the time until its answer came, in microseconds. The chip sends
// the question, with 32 bytes of data, and measures by itself, so the bus and the Pico are not in the number; the time to find the
// host in the network (ARP) is not in it either, but counts for timeout_ms. One at a time. Only with CYW_NET_TIGHT.
// POSIX has no call for this. While the radio sleeps between beacons an answer waits for the next beacon, up to 0.1 s.
//
//   cyw_net_info_t info;
//   uint32_t us;
//   if (!cyw_net_info(&info) && !cyw_ping(info.gateway, 1000, &us))
//       printf("the router answers after %lu us\n", (unsigned long)us);
//
// -1 and errno: ETIMEDOUT = no answer in time, EHOSTUNREACH = nobody in the network has the address (or the router is
// not there, for an address outside), or we have none, ENETDOWN = before cyw_net_start()
int cyw_ping(uint32_t address, uint32_t timeout_ms, uint32_t *us);
// ---- The time of day, only with CYW_NET_TIGHT -----------------------------------------------------
// The chip asks a time server (SNTP) and counts on by itself; the Pico only reads its clock. With CYW_NET_TLS it asks as soon
// as there is a network, else from the first call of one of these on.
//
//   struct timespec now;
//   while (cyw_clock_gettime(CLOCK_REALTIME, &now) && errno == ETIME)
//       sleep_ms(100);                      // the first answer takes 50 ms to some seconds
//
// The time since 1970 (UTC). wrong_ms, if not NULL: it is wrong by this at most, if the server was right: half of the time
// that its answer was on the way, and what the clock of the chip may have drifted since. The chip asks again before that is
// more than CYW_NET_TIME_GOOD_MS (100): every 15 to 40 minutes, less often the nearer the server is.
// -1 and errno: ETIME = the chip does not know the time yet, ENETDOWN = before cyw_net_start()
int cyw_net_time(struct timespec *now, uint32_t *wrong_ms);
// Whom the chip asks: a name or an address, as "time.example.com" or "192.168.1.1". NULL = the one of the build again, the
// CMake option CYW_NET_TIME_SERVER, which is pool.ntp.org if nobody sets it. first_of_network: the server that the network
// itself names (DHCP) is asked first, and this one only if there is none or it does not answer. After cyw_net_start(), at
// any time; it is asked at once. Not kept over a restart.
// -1 and errno: EINVAL = no such name can be, ENAMETOOLONG, ENETDOWN
int cyw_net_time_server(const char *server, bool first_of_network);
static inline int cyw_clock_gettime(clockid_t clock, struct timespec *now) {  // CLOCK_REALTIME only
    if (clock != CLOCK_REALTIME) {
        errno = EINVAL;
        return -1;
    }
    return cyw_net_time(now, NULL);
}
static inline time_t cyw_time(time_t *to) {  // seconds, or -1
    struct timespec now;
    if (cyw_net_time(&now, NULL))
        return -1;
    if (to)
        *to = now.tv_sec;
    return now.tv_sec;
}

int inet_pton(int family, const char *text, void *address);
const char *inet_ntop(int family, const void *address, char *text, socklen_t bytes);

// The POSIX names, unless CYW_NET_NO_POSIX_NAMES is defined. Functions and not macros, which would also replace
// members of other structures, such as poll() in pico/async_context.h
#ifndef CYW_NET_NO_POSIX_NAMES
static inline int socket(int domain, int type, int protocol) {
    return cyw_socket(domain, type, protocol);
}
static inline int bind(int fd, const struct sockaddr *address, socklen_t bytes) {
    return cyw_bind(fd, address, bytes);
}
static inline int listen(int fd, int backlog) {
    return cyw_listen(fd, backlog);
}
static inline int accept(int fd, struct sockaddr *address, socklen_t *bytes) {
    return cyw_accept(fd, address, bytes);
}
static inline int connect(int fd, const struct sockaddr *address, socklen_t bytes) {
    return cyw_connect(fd, address, bytes);
}
static inline int send(int fd, const void *data, size_t bytes, int flags) {
    return cyw_send(fd, data, bytes, flags);
}
static inline int recv(int fd, void *data, size_t bytes, int flags) {
    return cyw_recv(fd, data, bytes, flags);
}
static inline int sendto(int fd, const void *data, size_t bytes, int flags, const struct sockaddr *to,
                         socklen_t to_bytes) {
    return cyw_sendto(fd, data, bytes, flags, to, to_bytes);
}
static inline int recvfrom(int fd, void *data, size_t bytes, int flags, struct sockaddr *from, socklen_t *from_bytes) {
    return cyw_recvfrom(fd, data, bytes, flags, from, from_bytes);
}
static inline int shutdown(int fd, int how) {
    return cyw_shutdown(fd, how);
}
static inline int setsockopt(int fd, int level, int option, const void *value, socklen_t bytes) {
    return cyw_setsockopt(fd, level, option, value, bytes);
}
static inline int getsockopt(int fd, int level, int option, void *value, socklen_t *bytes) {
    return cyw_getsockopt(fd, level, option, value, bytes);
}
static inline int getsockname(int fd, struct sockaddr *address, socklen_t *bytes) {
    return cyw_getsockname(fd, address, bytes);
}
static inline int getpeername(int fd, struct sockaddr *address, socklen_t *bytes) {
    return cyw_getpeername(fd, address, bytes);
}
static inline int poll(struct pollfd *fds, uint32_t count, int timeout_ms) {
    return cyw_poll(fds, count, timeout_ms);
}
#define close(fd) cyw_closesocket(fd)  // the C library has a close() of its own
#endif
#ifdef __cplusplus
}
#endif
