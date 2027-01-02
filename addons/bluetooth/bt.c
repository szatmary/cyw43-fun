// SPDX-License-Identifier: MIT
// The Pico side of Bluetooth: file descriptors on the slots of the chip program, see chip/bt.c.
#include <string.h>
#include <sys/time.h>
#include "pico/stdlib.h"
#define CYW_NET_NO_POSIX_NAMES
#include "cyw_bt.h"
#include "cyw/regs.h"
#include "keys.h"
#include "program.h"

enum { POLL_US = 50, START_MS = 3000 };

static struct {
    bool open, nonblocking;
    uint32_t rx_out, tx_in;  // as in bt_control_t
    uint32_t rx_timeout_ms, tx_timeout_ms;  // 0 = none
} slots[BT_SLOTS];

static uint8_t own_address[6];
static bool started;

static int fail(int e) {
    errno = e;
    return -1;
}

// Result of a call of the chip, which returns -errno. bus is the error of the call itself
static int outcome(int bus, int result) {
    return bus ? fail(EIO) : result < 0 ? fail(-result) : result;
}

static int slot_of(int fd) {  // -1 = none
    int i = fd - CYW_BT_FD;
    return i >= 0 && i < BT_SLOTS && slots[i].open ? i : fail(EBADF);
}

static int look(int i, bt_status_t *s) {
    return CHIP(_read_bt_status)(i, 1, s) ? fail(EIO) : 0;
}

static int tell(int i) {
    bt_control_t c = {slots[i].rx_out, slots[i].tx_in};
    if (CHIP(_write_bt_control)(i, 1, &c))
        return fail(EIO);
    cyw_w32(SDIO_MAILBOX, SDIO_MAILBOX_INT_ACK_M);  // wakes the program
    return 0;
}

// The chip starts the indexes of a slot at ours, see bt_take_slot() there
int cyw_bt_adopt(int i) {
    bt_control_t c;
    if (CHIP(_read_bt_control)(i, 1, &c))
        return fail(EIO);
    memset(&slots[i], 0, sizeof slots[i]);
    slots[i].open = true;
    slots[i].rx_out = c.rx_out;
    slots[i].tx_in = c.tx_in;
    return CYW_BT_FD + i;
}

// ---- Start --------------------------------------------------------------------------------------

int cyw_bt_start(const cyw_bt_config_t *config) {
    bt_setup_t setup = {.class_of_device = config->class_of_device, .io = config->io,
                        .need_passkey = config->need_passkey, .classic = config->classic};
    if (started)
        return CYW_OK;
    if (strlen(config->name) > BT_NAME_MAX || config->io > CYW_BT_KEYBOARD || (config->classic && !CYW_BT_CLASSIC) ||
        ((config->need_passkey || config->bonds) && !CYW_BT_BONDING))
        return CYW_E_RANGE;
    strcpy(setup.name, config->name);
    int e = cyw_bt_program_start(own_address);
    if (e)
        return e;
    memcpy(setup.address, own_address, 6);
    if (CYW_BT_BONDING && cyw_bt_keys_load(config->bonds))
        return CYW_E_BUS;
    int result = 0;
    e = CHIP(_bt_begin)(&setup, &result);
    if (e || result)
        return e ? e : CYW_E_NO_START;
    for (absolute_time_t end = make_timeout_time_ms(START_MS);;) {
        uint32_t working = 0;
        e = CHIP(_read_bt_working)(&working);
        if (e)
            return e;
        if (working)
            break;
        if (time_reached(end))
            return CYW_E_TIMEOUT;
        sleep_ms(1);
    }
    started = true;
    return CYW_OK;
}

int cyw_bt_address(uint8_t address[6]) {
    if (!started)
        return fail(ENETDOWN);
    memcpy(address, own_address, 6);
    return 0;
}

int cyw_bt_advertise(bool on) {
    return started ? outcome(CHIP(_bt_advertise)(on), 0) : fail(ENETDOWN);
}

int cyw_bt_discoverable(bool on) {
    int r = 0;
    return started ? outcome(CHIP(_bt_discoverable)(on, &r), r) : fail(ENETDOWN);
}

int cyw_bt_forget_bonds(void) {
    return started ? outcome(CHIP(_bt_forget_bonds)(), 0) : fail(ENETDOWN);
}

int cyw_bt_events(void) {
    if (!started)
        return fail(ENETDOWN);
    return slots[0].open ? CYW_BT_FD : cyw_bt_adopt(0);
}

static int answer(uint8_t link, uint32_t what, uint32_t passkey) {
    int r = 0;
    return started ? outcome(CHIP(_bt_answer)(link, what, passkey, &r), r) : fail(ENETDOWN);
}

int cyw_bt_confirm(uint8_t link, bool same) {
    return answer(link, same ? BT_CONFIRM : BT_REJECT, 0);
}

int cyw_bt_passkey(uint8_t link, uint32_t passkey) {
    return passkey > 999999 ? fail(EINVAL) : answer(link, BT_PASSKEY, passkey);
}

int cyw_bt_pair(uint8_t link) {
    return answer(link, BT_PAIR, 0);
}

int cyw_bt_disconnect(uint8_t link) {
    return answer(link, BT_DISCONNECT, 0);
}

// ---- GATT server --------------------------------------------------------------------------------

// 4 or 32 hexadecimal digits, with any "-" between them. Returns the bytes, 0 = wrong
static uint8_t parse_uuid(const char *text, uint8_t to[16]) {
    uint32_t digits = 0;
    memset(to, 0, 16);
    for (; *text; text++) {
        char c = *text | 0x20;
        if (*text == '-')
            continue;
        int v = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
        if (v < 0 || digits == 32)
            return 0;
        to[digits / 2] |= v << (digits & 1 ? 0 : 4);
        digits++;
    }
    return digits == 4 || digits == 32 ? digits / 2 : 0;
}

int cyw_gatt_serve(const cyw_gatt_t *table, uint32_t count, int fds[]) {
    if (!started)
        return fail(ENETDOWN);
    for (uint32_t i = 0; i < count; i++) {
        bt_characteristic_t c = {.flags = table[i].flags, .size = table[i].size, .queue = table[i].queue};
        c.service_bytes = parse_uuid(table[i].service, c.service);
        c.uuid_bytes = parse_uuid(table[i].uuid, c.uuid);
        if (!c.service_bytes || !c.uuid_bytes)
            return fail(EINVAL);
        int r = 0;
        r = outcome(CHIP(_bt_gatt_add)(&c, &r), r);
        if (r < 0)
            return -1;
        fds[i] = cyw_bt_adopt(r);
        if (fds[i] < 0)
            return -1;
    }
    return 0;
}

// ---- Rings --------------------------------------------------------------------------------------

static void ring_read(bt_ring_t r, uint32_t count, void *to, uint32_t n) {
    uint32_t at = count % r.size, first = MIN(n, r.size - at);
    cyw_read(r.at + at, to, first);
    cyw_read(r.at, (uint8_t *)to + first, n - first);
}

static void ring_write(bt_ring_t r, uint32_t count, const void *from, uint32_t n) {
    uint32_t at = count % r.size, first = MIN(n, r.size - at);
    cyw_write(r.at + at, from, first);
    cyw_write(r.at, (const uint8_t *)from + first, n - first);
}

static bool is_socket(int i) {
    return i >= 1 && i < BT_GATT_SLOT;
}

static uint32_t message_bytes(uint32_t bytes) {
    return 4 + ((bytes + 3) & ~3u);
}

static uint32_t room(int i, const bt_status_t *s) {
    return s->tx.size - (slots[i].tx_in - s->tx_out);
}

// A connection that waits for accept() on this socket, 0 = none, or -1
static int waiting_for(int listener) {
    bt_status_t all[BT_SLOTS];
    if (CHIP(_read_bt_status)(0, BT_SLOTS, all))
        return fail(EIO);
    for (int i = 1; i < BT_GATT_SLOT; i++)
        if (all[i].parent == (uint32_t)listener && (all[i].state == BT_CONNECTED || all[i].state == BT_ENDED))
            return i;
    return 0;
}

short cyw_bt_ready(int fd) {
    bt_status_t s;
    int i = slot_of(fd);
    if (i < 0)
        return POLLNVAL;
    if ((CYW_BT_BONDING && cyw_bt_keys_keep()) || look(i, &s))
        return POLLERR;
    short in = s.rx_in != slots[i].rx_out ? POLLIN : 0;
    if (!is_socket(i))
        return in | (i && room(i, &s) >= message_bytes(s.longest) ? POLLOUT : 0);
    switch (s.state) {
    case BT_LISTENS: {
        int waits = waiting_for(i);
        return waits < 0 ? POLLERR : waits ? POLLIN : 0;
    }
    case BT_CONNECTED: return in | (room(i, &s) ? POLLOUT : 0);
    case BT_ENDED: return POLLIN | POLLOUT | POLLHUP;
    default: return 0;
    }
}

// Until one of `events`, an end or an error. ms 0 = no limit
static int wait_for(int i, short events, bool now, uint32_t ms) {
    for (uint64_t start = time_us_64();;) {
        short e = cyw_bt_ready(CYW_BT_FD + i);
        if (e & POLLERR)
            return -1;  // with errno
        if (e & (events | POLLHUP))
            return 0;
        if (now || slots[i].nonblocking || (ms && time_us_64() - start >= ms * 1000ull))
            return fail(EAGAIN);
        if (cyw_box(&CYW_BT_PROGRAM).state != CYW_ALIVE)
            return fail(EIO);  // cyw_print_log() tells why
        sleep_us(POLL_US);
    }
}

// ---- Functions for cyw_net.h --------------------------------------------------------------------

int cyw_bt_socket(int type, int protocol) {
    if (!started)
        return fail(ENETDOWN);
    if (type != SOCK_STREAM)
        return fail(EPROTOTYPE);
    if (protocol != BTPROTO_RFCOMM)
        return fail(EPROTONOSUPPORT);
#if CYW_BT_CLASSIC
    int r = 0;
    r = outcome(CHIP(_bt_open)(&r), r);
    return r < 0 ? -1 : cyw_bt_adopt(r);
#else
    return fail(EPROTONOSUPPORT);
#endif
}

#if CYW_BT_CLASSIC
static uint8_t channels[BT_SLOTS];  // from bind() until listen()

int cyw_bt_bind(int fd, const struct sockaddr *address, socklen_t bytes) {
    int i = slot_of(fd);
    if (i < 0)
        return -1;
    if (!is_socket(i))
        return fail(ENOTSOCK);
    if (!address || bytes < sizeof(struct sockaddr_rc))
        return fail(EINVAL);
    if (address->sa_family != AF_BLUETOOTH)
        return fail(EAFNOSUPPORT);
    channels[i] = ((const struct sockaddr_rc *)address)->rc_channel;
    return 0;
}

int cyw_bt_listen(int fd, int backlog) {  // CYW_BT_SOCKETS is the limit of the backlog
    int i = slot_of(fd), r = 0;
    if (i < 0)
        return -1;
    if (!is_socket(i))
        return fail(ENOTSOCK);
    return outcome(CHIP(_bt_listen)(i, channels[i], &r), r);
}

static void give_address(struct sockaddr *to, socklen_t *bytes, const uint8_t address[6], uint8_t channel) {
    if (!to)
        return;
    struct sockaddr_rc a = {.rc_family = AF_BLUETOOTH, .rc_channel = channel};
    for (int i = 0; i < 6; i++)
        a.rc_bdaddr.b[i] = address[5 - i];
    memcpy(to, &a, MIN(*bytes, sizeof a));
    *bytes = sizeof a;
}

int cyw_bt_accept(int fd, struct sockaddr *address, socklen_t *bytes) {
    int i = slot_of(fd), r = 0;
    bt_status_t s;
    if (i < 0 || look(i, &s))
        return -1;
    if (s.state != BT_LISTENS)
        return fail(EINVAL);
    if (wait_for(i, POLLIN, false, slots[i].rx_timeout_ms))
        return -1;
    int from = waiting_for(i);
    if (from < 0 || look(from, &s) || outcome(CHIP(_bt_take)(from, &r), r) < 0)
        return -1;
    give_address(address, bytes, s.address, s.channel);
    return cyw_bt_adopt(from);
}

int cyw_bt_getsockname(int fd, struct sockaddr *address, socklen_t *bytes) {
    bt_status_t s;
    int i = slot_of(fd);
    if (i < 0 || look(i, &s))
        return -1;
    give_address(address, bytes, own_address, s.channel);
    return 0;
}

int cyw_bt_getpeername(int fd, struct sockaddr *address, socklen_t *bytes) {
    bt_status_t s;
    int i = slot_of(fd);
    if (i < 0 || look(i, &s))
        return -1;
    if (!is_socket(i) || (s.state != BT_CONNECTED && s.state != BT_ENDED))
        return fail(ENOTCONN);
    give_address(address, bytes, s.address, s.channel);
    return 0;
}
#else
int cyw_bt_bind(int fd, const struct sockaddr *address, socklen_t bytes) { return fail(ENOTSOCK); }
int cyw_bt_listen(int fd, int backlog) { return fail(ENOTSOCK); }
int cyw_bt_accept(int fd, struct sockaddr *address, socklen_t *bytes) { return fail(ENOTSOCK); }
int cyw_bt_getsockname(int fd, struct sockaddr *address, socklen_t *bytes) { return fail(ENOTSOCK); }
int cyw_bt_getpeername(int fd, struct sockaddr *address, socklen_t *bytes) { return fail(ENOTSOCK); }
#endif

int cyw_bt_send(int fd, const void *data, size_t bytes, int flags) {
    int i = slot_of(fd);
    bt_status_t s;
    if (i < 0)
        return -1;
    if (i == 0)
        return fail(EOPNOTSUPP);
    size_t sent = 0;
    do {
        if (look(i, &s))
            return -1;
        if (!is_socket(i) && bytes > s.longest)
            return fail(EMSGSIZE);
        if (is_socket(i) && s.state != BT_CONNECTED && s.state != BT_ENDED)
            return fail(ENOTCONN);
        if (wait_for(i, POLLOUT, flags & MSG_DONTWAIT, slots[i].tx_timeout_ms) || look(i, &s))
            return sent ? (int)sent : -1;
        if (s.state == BT_ENDED)
            return sent ? (int)sent : fail(EPIPE);
        uint32_t n = bytes - sent;
        if (is_socket(i)) {
            n = MIN(n, room(i, &s));
            ring_write(s.tx, slots[i].tx_in, (const uint8_t *)data + sent, n);
            slots[i].tx_in += n;
        } else {
            ring_write(s.tx, slots[i].tx_in, &n, 4);
            ring_write(s.tx, slots[i].tx_in + 4, data, n);
            slots[i].tx_in += message_bytes(n);
        }
        if (tell(i))
            return -1;
        sent += n;
    } while (sent < bytes);
    return sent;
}

int cyw_bt_recv(int fd, void *data, size_t bytes, int flags) {
    int i = slot_of(fd);
    bt_status_t s;
    if (i < 0 || look(i, &s))
        return -1;
    if (is_socket(i) && s.state != BT_CONNECTED && s.state != BT_ENDED)
        return fail(ENOTCONN);
    if (wait_for(i, POLLIN, flags & MSG_DONTWAIT, slots[i].rx_timeout_ms) || look(i, &s))
        return -1;
    uint32_t n = s.rx_in - slots[i].rx_out, whole;
    if (is_socket(i)) {
        n = whole = MIN(n, bytes);  // 0: the other side has ended
        ring_read(s.rx, slots[i].rx_out, data, n);
    } else {
        ring_read(s.rx, slots[i].rx_out, &n, 4);
        whole = message_bytes(n);
        n = MIN(n, bytes);  // the rest of a longer one is lost
        ring_read(s.rx, slots[i].rx_out + 4, data, n);
    }
    if (!(flags & MSG_PEEK))
        slots[i].rx_out += whole;
    return tell(i) ? -1 : (int)n;
}

int cyw_bt_close(int fd) {
    int i = slot_of(fd);
    if (i < 0)
        return -1;
    if (!is_socket(i))
        return fail(EOPNOTSUPP);  // they stay
    slots[i].open = false;
#if CYW_BT_CLASSIC
    int r = 0;
    channels[i] = 0;
    return outcome(CHIP(_bt_close)(i, &r), r);
#endif
}

int cyw_bt_nonblock(int fd, bool on) {
    int i = slot_of(fd);
    if (i < 0)
        return -1;
    slots[i].nonblocking = on;
    return 0;
}

int cyw_bt_setsockopt(int fd, int level, int option, const void *value, socklen_t bytes) {
    int i = slot_of(fd);
    const struct timeval *t = value;
    if (i < 0)
        return -1;
    if (level != SOL_SOCKET || (option != SO_RCVTIMEO && option != SO_SNDTIMEO))
        return fail(ENOPROTOOPT);
    if (bytes < sizeof *t)
        return fail(EINVAL);
    *(option == SO_RCVTIMEO ? &slots[i].rx_timeout_ms : &slots[i].tx_timeout_ms) =
        t->tv_sec * 1000 + (t->tv_usec + 999) / 1000;
    return 0;
}
