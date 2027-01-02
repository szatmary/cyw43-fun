// SPDX-License-Identifier: MIT
// Bluetooth in the Wi-Fi chip, with TCP/IP or alone, driven by single letters over USB. Every answer ends with a
// line "END". Events are printed when they come, and what arrives is sent back. Commands:
//   R  restart the Pico and the chip
//   0 to 3  what the device has for pairing, see cyw_bt.h; before b
//   b  start everything        a/o  advertise on/off          d/u  discoverable on/off (classic)
//   x  disconnect              y/n  the passkeys are the same or not
//   p  ask the last device to pair                            f  forget all bonds
//   v  send a value            s  scan for networks           h  health and memory of the chip
//   t  tests that need no other device                        l  keys that the chip has
//   w  change a key that is only for the test, and wait until it is in the flash
//   c  destroy the newest copy in the flash, like a power cut while it was written
//   k123456  the passkey that the other device shows
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include "hardware/flash.h"
#include "hardware/sync.h"
#include "hardware/watchdog.h"
#if CYW_NET_BLUETOOTH
#include "pico/cyw43_arch.h"
#endif
#include "pico/stdlib.h"
#include "cyw_bt.h"
#include "cyw_store.h"
#include "keys.h"
#include "program.h"

#define SERVICE "6e400001-b5a3-f393-e0a9-e50e24dcca9e"
static const cyw_gatt_t table[] = {
    {SERVICE, "6e400002-b5a3-f393-e0a9-e50e24dcca9e", CYW_GATT_WRITE | CYW_GATT_WRITE_NO_RESPONSE, 200, 512},
    {SERVICE, "6e400003-b5a3-f393-e0a9-e50e24dcca9e", CYW_GATT_READ | CYW_GATT_NOTIFY, 200, 512},
    {SERVICE, "6e400004-b5a3-f393-e0a9-e50e24dcca9e", CYW_GATT_READ | CYW_GATT_WRITE | CYW_GATT_AUTHENTICATED, 32, 0},
};
enum { COUNT = sizeof table / sizeof *table, INPUT = 0, OUTPUT = 1, SECRET = 2 };
static int gatt[COUNT], events = -1, serial = -1, client = -1, number;
static uint8_t link, io = CYW_BT_DISPLAY_YES_NO;

static void check(const char *what, bool good) {
    printf("%s: %s\n", good ? "ok" : "FAILED", what);
}

// The program keeps the keys of bonded devices, here in the flash: see cyw_bt_bonds_t
static int bonds_load(void *data, size_t room) {
    return cyw_store_get(CYW_STORE_BONDS, 1, data, room);
}

static int bonds_save(const void *data, size_t bytes) {
    return cyw_store_set(CYW_STORE_BONDS, 1, data, bytes);
}

static const cyw_bt_bonds_t bonds_in_store = {bonds_load, bonds_save};

static void start(void) {
    const cyw_bt_config_t config = {.name = "cyw43-fun", .io = io, .need_passkey = io != CYW_BT_NO_INPUT_OUTPUT,
                                    .classic = CYW_BT_CLASSIC, .class_of_device = 0x1f00, .bonds = &bonds_in_store};
    uint64_t t = time_us_64();
    int e = cyw_bt_start(&config);
    printf("start: %d (%s) in %llu ms\n", e, cyw_strerror(e), (time_us_64() - t) / 1000);
    if (e) {
        cyw_print_log();
        return;
    }
    events = cyw_bt_events();
    check("GATT server", !cyw_gatt_serve(table, COUNT, gatt));
    uint8_t a[6];
    check("address", !cyw_bt_address(a));
    printf("address %02x:%02x:%02x:%02x:%02x:%02x\n", a[0], a[1], a[2], a[3], a[4], a[5]);
#if CYW_BT_CLASSIC
    struct sockaddr_rc any = {.rc_family = AF_BLUETOOTH, .rc_channel = 0};
    serial = socket(AF_BLUETOOTH, SOCK_STREAM, BTPROTO_RFCOMM);
    check("RFCOMM listens", serial >= 0 && !bind(serial, (struct sockaddr *)&any, sizeof any) && !listen(serial, 1));
    socklen_t n = sizeof any;
    getsockname(serial, (struct sockaddr *)&any, &n);
    printf("serial port on channel %d\n", any.rc_channel);
#endif
}

static void on_event(void) {
    static const char *const names[] = {"?", "connected", "disconnected", "show", "compare", "enter", "paired", "encrypted"};
    cyw_bt_event_t e;
    if (recv(events, &e, sizeof e, 0) != sizeof e)
        return;
    link = e.link;
    printf("%s: link %d %s, error 0x%02x, authenticated %d, passkey %06lu\n", names[e.type], e.link,
           e.classic ? "classic" : "LE", e.error, e.authenticated, e.passkey);
}

static void enter(void) {  // k, then six digits
    uint32_t passkey = 0;
    for (int i = 0; i < 6; i++)
        passkey = passkey * 10 + getchar() - '0';
    int r = cyw_bt_passkey(link, passkey);
    printf("passkey %06lu: %d\n", passkey, r);
}

static void on_data(int from, int to, const char *name) {
    char text[201];
    int n = recv(from, text, sizeof text - 1, 0);
    if (n <= 0) {
        printf("%s ended\n", name);
        close(from);
        client = -1;
        return;
    }
    text[n] = 0;
    if (from != client)
        printf("%s: %d bytes \"%s\"\n", name, n, text);
    if (to >= 0 && send(to, text, n, 0) != n)
        printf("%s: not sent back, errno %d\n", name, errno);
}

static void serve(void) {
    struct pollfd p[] = {{events, POLLIN}, {gatt[INPUT], POLLIN}, {gatt[SECRET], POLLIN}, {serial, POLLIN}, {client, POLLIN}};
    if (poll(p, 5, 0) < 0) {
        printf("poll: errno %d\n", errno);
        cyw_print_log();
        events = -1;
        return;
    }
    if (p[0].revents)
        on_event();
    if (p[1].revents)
        on_data(gatt[INPUT], gatt[OUTPUT], "characteristic");
    if (p[2].revents)
        on_data(gatt[SECRET], -1, "encrypted characteristic");
    if (p[3].revents) {
        client = accept(serial, NULL, NULL);
        printf("serial port: fd %d\n", client);
    }
    if (p[4].revents)
        on_data(client, client, "serial port");
}

#if CYW_NET_BLUETOOTH
static int networks;
static int on_network(void *unused, const cyw43_ev_scan_result_t *r) {
    networks++;
    return 0;
}

static void scan(void) {
    cyw43_wifi_scan_options_t o = {0};
    networks = 0;
    int e = cyw43_wifi_scan(&cyw43_state, &o, NULL, on_network);
    while (!e && cyw43_wifi_scan_active(&cyw43_state)) {
        sleep_ms(10);
        watchdog_update();
    }
    printf("scan: %d, %d results\n", e, networks);
}
#endif

static void health(void) {
    bt_health_t h;
    if (CHIP(_read_bt_health)(&h)) {
        printf("no answer\n");
        cyw_print_log();
        return;
    }
#if CYW_NET_BLUETOOTH
    net_health_t n;
    if (!cyw_net_chip_read_health(&n))
        printf("program %lu bytes, free %lu, stack never used %lu\n", cyw_net_chip.total, cyw_wifi_free(), n.stack_left);
#endif
    printf("HCI in %lu, out %lu, errors %lu, keys not stored %lu\n", h.hci_in, h.hci_out, h.hci_error, h.no_key_room);
    printf("longest round %lu us, before the start was over %lu us, its stack never used %lu\n", h.longest_us, h.start_us, h.stack_left);
    cyw_print_log();
}

static void tests(void) {
    char text[250] = "0123456789";
        check("value is taken", send(gatt[OUTPUT], text, 200, 0) == 200);
    check("a longer one is not", send(gatt[OUTPUT], text, 201, 0) < 0 && errno == EMSGSIZE);
    int sent = 0;
    while (sent < 200 && send(gatt[OUTPUT], text, 200, 0) == 200)
        sent++;
    check("200 values, nobody subscribed", sent == 200);
    check("nothing to receive", recv(gatt[INPUT], text, 10, MSG_DONTWAIT) < 0 && errno == EAGAIN);
    struct timeval t = {0, 50000};
    uint64_t start = time_us_64();
    check("timeout", !setsockopt(gatt[INPUT], SOL_SOCKET, SO_RCVTIMEO, &t, sizeof t) && recv(gatt[INPUT], text, 10, 0) < 0 &&
                         errno == EAGAIN && time_us_64() - start >= 50000);
    struct pollfd p = {gatt[OUTPUT], POLLIN | POLLOUT};
    check("poll", poll(&p, 1, 0) == 1 && p.revents == POLLOUT);
    p.fd = CYW_BT_FD + 50;
    check("poll of a wrong descriptor", poll(&p, 1, 0) == 1 && p.revents == POLLNVAL);
    check("pairing without a connection", cyw_bt_pair(0) < 0 && errno == ENOTCONN);
    check("no more characteristics than there is room", cyw_gatt_serve((cyw_gatt_t[]){{"180f", "2a19", CYW_GATT_READ, 512, 65000}}, 1, (int[1]){0}) < 0 && errno == ENOMEM);
    int tcp = socket(AF_INET, SOCK_STREAM, 0);
#if CYW_NET_BLUETOOTH
    check("a TCP socket next to it", tcp >= 0 && tcp < CYW_BT_FD && !close(tcp));
#else
    check("no TCP in this build", tcp < 0 && errno == EAFNOSUPPORT);
#endif
#if CYW_BT_CLASSIC
    int more = socket(AF_BLUETOOTH, SOCK_STREAM, BTPROTO_RFCOMM);
    struct sockaddr_rc same = {.rc_family = AF_BLUETOOTH, .rc_channel = 1};
    check("a channel in use", !bind(more, (struct sockaddr *)&same, sizeof same) && listen(more, 1) < 0 && errno == EADDRINUSE);
    socklen_t n = sizeof same;
    check("no peer", getpeername(more, (struct sockaddr *)&same, &n) < 0 && errno == ENOTCONN);
    check("close", !close(more) && close(more) < 0 && errno == EBADF);
    for (int i = 0; i < 20; i++) {
        more = socket(AF_BLUETOOTH, SOCK_STREAM, BTPROTO_RFCOMM);
        if (more < 0 || listen(more, 1) || close(more))
            break;
        number = i + 1;
    }
    check("20 times open, listen, close", number == 20);
#else
    check("no RFCOMM in this build", socket(AF_BLUETOOTH, SOCK_STREAM, BTPROTO_RFCOMM) < 0 && errno == EPROTONOSUPPORT);
#endif
}

enum { TEST_KEY = 0x54455354 };
static bt_keys_t k;

static void keys(void) {
    if (CHIP(_read_bt_keys)(&k))
        return;
    printf("%lu changes, %lu bytes:", k.changes, k.used);
    for (uint32_t at = 0; at < k.used;) {  // names and lengths only
        uint32_t r[2];
        memcpy(r, k.data + at, 8);
        printf(" %c%c%c%c(%lu)", (int)(r[0] >> 24), (int)(r[0] >> 16 & 255), (int)(r[0] >> 8 & 255), (int)(r[0] & 255), r[1]);
        if (r[0] == TEST_KEY)
            printf(" = %lu", *(uint32_t *)(k.data + at + 8));
        at += 8 + ((r[1] + 3) & ~3u);
    }
    uint32_t sum = 0;
    for (uint32_t i = 0; i < k.used; i++)
        sum = sum * 31 + k.data[i];
    printf(", sum %08lx\n", sum);
}

// There is no function for it: the test does what the chip does, while the chip has nothing to do with keys
static void change_key(void) {
    uint32_t at = 0;
    if (CHIP(_read_bt_keys)(&k))
        return;
    uint32_t *w = (uint32_t *)k.data;
    while (at < k.used && w[at / 4] != TEST_KEY)
        at += 8 + ((w[at / 4 + 1] + 3) & ~3u);
    uint32_t value = at < k.used ? w[at / 4 + 2] + 1 : 1;
    w[at / 4] = TEST_KEY;
    w[at / 4 + 1] = 4;
    w[at / 4 + 2] = value;
    if (at == k.used)
        k.used += 12;
    k.changes += 2;
    CHIP(_write_bt_keys)(&k);
    int e = 0;
    uint64_t longest = 0;
    for (absolute_time_t end = make_timeout_time_ms(600); !e && !time_reached(end);) {
        uint64_t t = time_us_64();
        e = cyw_bt_keys_keep();
        longest = MAX(longest, time_us_64() - t);
    }
    printf("test key %lu: %d, longest stop %llu us\n", value, e, longest);
}

static void cut(void) {
    static uint8_t page[FLASH_PAGE_SIZE];
    const uint32_t *a = (const uint32_t *)(XIP_BASE + CYW_STORE_AT), *b = a + FLASH_SECTOR_SIZE / 4;
    bool second = a[0] != b[0] ? b[0] != ~0u : (int32_t)(b[1] - a[1]) > 0;  // magic, then number
    uint32_t at = CYW_STORE_AT + second * FLASH_SECTOR_SIZE;
    memcpy(page, second ? b : a, sizeof page);
    uint32_t was = save_and_disable_interrupts();
    flash_range_erase(at, FLASH_SECTOR_SIZE);
    flash_range_program(at, page, sizeof page);  // the other pages are missing
    restore_interrupts(was);
    printf("copy %lu is cut\n", *(uint32_t *)(page + 4));
}

static void result(const char *what, int r) {
    printf("%s: %d, errno %d\n", what, r, r < 0 ? errno : 0);
}

int main(void) {
    stdio_init_all();
    watchdog_enable(8000, 1);
    for (;;) {
        int c = getchar_timeout_us(1000);
        watchdog_update();
        if (events >= 0)
            serve();
        if (c <= ' ')
            continue;
        if (c == 'R')
            watchdog_reboot(0, 0, 0);
        if (c >= '0' && c <= '3') {
            io = c - '0';
            printf("io %d\nEND\n", io);
            continue;
        }
        if (events < 0 && c != 'b') {
            printf("first b\nEND\n");
            continue;
        }
        switch (c) {
        case 'b': start(); break;
        case 'a': result("advertise", cyw_bt_advertise(true)); break;
        case 'o': result("advertise off", cyw_bt_advertise(false)); break;
        case 'd': result("discoverable", cyw_bt_discoverable(true)); break;
        case 'u': result("hidden", cyw_bt_discoverable(false)); break;
        case 'x': result("disconnect", cyw_bt_disconnect(link)); break;
        case 'y': result("same", cyw_bt_confirm(link, true)); break;
        case 'n': result("different", cyw_bt_confirm(link, false)); break;
        case 'p': result("pair", cyw_bt_pair(link)); break;
        case 'f': result("forget", cyw_bt_forget_bonds()); break;
        case 'v': {
            char text[20];
            int n = snprintf(text, sizeof text, "value %d", ++number);
            result("value", send(gatt[OUTPUT], text, n, 0));
            break;
        }
#if CYW_NET_BLUETOOTH
        case 's': scan(); break;
#endif
        case 'h': health(); break;
        case 't': tests(); break;
        case 'k': enter(); break;
        case 'l': keys(); break;
        case 'w': change_key(); break;
        case 'c': cut(); break;
        default: printf("?\n");
        }
        printf("END\n");
    }
}
