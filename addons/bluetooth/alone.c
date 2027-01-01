// SPDX-License-Identifier: MIT
// Bluetooth without Wi-Fi: the chip program has the whole memory of the Wi-Fi CPU. Also the functions
// of cyw_net.h that pico/sockets has otherwise.
#include "pico/stdlib.h"
#include "pico/unique_id.h"
#define CYW_NET_NO_POSIX_NAMES
#include "cyw_bt.h"
#include "cyw/bluetooth.h"
#include "program.h"

int cyw_bt_program_start(uint8_t address[6]) {
    // Without the Wi-Fi firmware nobody reads the address of the chip. Bit 1 of the first byte: not given
    // out by the IEEE. The same at every start
    pico_unique_board_id_t id;
    pico_get_unique_board_id(&id);
    for (int i = 0; i < 6; i++)
        address[i] = id.id[PICO_UNIQUE_BOARD_ID_SIZE_BYTES - 6 + i];
    address[0] = (address[0] & 0xfc) | 2;
    int e = cyw_run(&cyw_bt_chip);
    return e ? e : cyw_bt_firmware(cyw_bt_chip_bt_hci);
}

static int fail(int e) {
    errno = e;
    return -1;
}

int cyw_socket(int domain, int type, int protocol) {
    return domain == AF_BLUETOOTH ? cyw_bt_socket(type, protocol) : fail(EAFNOSUPPORT);
}

int cyw_bind(int fd, const struct sockaddr *address, socklen_t bytes) {
    return cyw_bt_bind(fd, address, bytes);
}

int cyw_listen(int fd, int backlog) {
    return cyw_bt_listen(fd, backlog);
}

int cyw_accept(int fd, struct sockaddr *address, socklen_t *bytes) {
    return cyw_bt_accept(fd, address, bytes);
}

int cyw_send(int fd, const void *data, size_t bytes, int flags) {
    return cyw_bt_send(fd, data, bytes, flags);
}

int cyw_recv(int fd, void *data, size_t bytes, int flags) {
    return cyw_bt_recv(fd, data, bytes, flags);
}

int cyw_closesocket(int fd) {
    return cyw_bt_close(fd);
}

int cyw_setsockopt(int fd, int level, int option, const void *value, socklen_t bytes) {
    return cyw_bt_setsockopt(fd, level, option, value, bytes);
}

int cyw_getsockname(int fd, struct sockaddr *address, socklen_t *bytes) {
    return cyw_bt_getsockname(fd, address, bytes);
}

int cyw_getpeername(int fd, struct sockaddr *address, socklen_t *bytes) {
    return cyw_bt_getpeername(fd, address, bytes);
}

int cyw_nonblock(int fd, bool on) {
    return cyw_bt_nonblock(fd, on);
}

int cyw_poll(struct pollfd *fds, uint32_t count, int timeout_ms) {
    uint64_t start = time_us_64();
    for (;;) {
        int ready = 0;
        for (uint32_t i = 0; i < count; i++) {
            fds[i].revents = fds[i].fd < 0 ? 0 : cyw_bt_ready(fds[i].fd) & (fds[i].events | POLLERR | POLLHUP | POLLNVAL);
            ready += fds[i].revents != 0;
        }
        if (ready || (timeout_ms >= 0 && time_us_64() - start >= timeout_ms * 1000ull))
            return ready;
        if (cyw_box(&cyw_bt_chip).state != CYW_ALIVE)
            return fail(EIO);  // cyw_print_log() tells why
        sleep_us(50);
    }
}
