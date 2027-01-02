#include "bt_ops.h"
#include <stdio.h>
#include <string.h>
#include "cyw_bt.h"
#include "cyw_net_chip.h"
#include "cyw_store.h"
#include "ops.h"

// The same as tests/wifi_bt has, so that tests/wifi_bt/peer is the other side: what is written to the first comes back from the second
#define SERVICE "6e400001-b5a3-f393-e0a9-e50e24dcca9e"
static const cyw_gatt_t table[] = {
    {SERVICE, "6e400002-b5a3-f393-e0a9-e50e24dcca9e", CYW_GATT_WRITE | CYW_GATT_WRITE_NO_RESPONSE, 200, 512},
    {SERVICE, "6e400003-b5a3-f393-e0a9-e50e24dcca9e", CYW_GATT_READ | CYW_GATT_NOTIFY, 200, 512},
    {SERVICE, "6e400004-b5a3-f393-e0a9-e50e24dcca9e", CYW_GATT_READ | CYW_GATT_WRITE | CYW_GATT_AUTHENTICATED, 32, 0},
};
enum { COUNT = sizeof table / sizeof *table, INPUT = 0, OUTPUT = 1, SECRET = 2 };
static int gatt[COUNT], events = -1;
static uint8_t link;

// The program keeps the keys of bonded devices, here in the flash: see cyw_bt_bonds_t
static int bonds_load(void *data, size_t room) {
    return cyw_store_get(CYW_STORE_BONDS, 1, data, room);
}

static int bonds_save(const void *data, size_t bytes) {
    return cyw_store_set(CYW_STORE_BONDS, 1, data, bytes);
}

static const cyw_bt_bonds_t bonds_in_store = {bonds_load, bonds_save};

// io: what the device has for pairing, 0 to 3 as in cyw_bt.h
static void do_start(char **a, int n) {
    uint32_t io = ops_number(a[0]);
    const cyw_bt_config_t config = {.name = "cyw43-fun", .io = io, .need_passkey = io != CYW_BT_NO_INPUT_OUTPUT,
                                    .bonds = &bonds_in_store};
    uint8_t m[6];
    int e = cyw_bt_start(&config);
    if (e) {
        ops_fail("CHIP", " %d %s", e, cyw_strerror(e));
        return;
    }
    events = cyw_bt_events();
    if (events < 0 || cyw_gatt_serve(table, COUNT, gatt) || cyw_bt_address(m))
        ops_errno("");
    else
        ops_ok("address=%02x%02x%02x%02x%02x%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
}

static void do_advertise(char **a, int n) {
    ops_result(cyw_bt_advertise(ops_number(a[0])));
}

static void do_forget(char **a, int n) {
    ops_result(cyw_bt_forget_bonds());
}

static void do_passkey(char **a, int n) {
    ops_result(cyw_bt_passkey(link, ops_number(a[0])));
}

// What has happened since the last time, one word each, and what was written is sent back
static void do_events(char **a, int n) {
    static const char *const names[] = {"?", "connected", "disconnected", "show", "compare", "enter", "paired", "encrypted"};
    char text[400] = "", value[201];
    uint32_t echoed = 0, secrets = 0;
    cyw_bt_event_t e;
    for (int r; (r = recv(gatt[INPUT], value, sizeof value, MSG_DONTWAIT)) > 0; echoed++)
        if (send(gatt[OUTPUT], value, r, 0) != r) {
            ops_errno(" echo");
            return;
        }
    while (recv(gatt[SECRET], value, sizeof value, MSG_DONTWAIT) > 0)
        secrets++;
    while (strlen(text) < sizeof text - 40 && recv(events, &e, sizeof e, MSG_DONTWAIT) == sizeof e) {
        link = e.link;
        snprintf(text + strlen(text), sizeof text - strlen(text), " %s:%02x:%d:%06lu", names[e.type], e.error, e.authenticated, e.passkey);
    }
    ops_ok("echoed=%lu secrets=%lu%s", echoed, secrets, text);
}

static void do_health(char **a, int n) {
    bt_health_t h;
    if (cyw_net_chip_read_bt_health(&h))
        ops_fail("CHIP", "");
    else
        ops_ok("hci_in=%lu hci_out=%lu hci_error=%lu no_key_room=%lu longest_us=%lu start_us=%lu stack_left=%lu", h.hci_in, h.hci_out,
               h.hci_error, h.no_key_room, h.longest_us, h.start_us, h.stack_left);
}

static const command_t commands[] = {
    {"start", 1, do_start},
    {"advertise", 1, do_advertise},
    {"forget", 0, do_forget},
    {"passkey", 1, do_passkey},
    {"events", 0, do_events},
    {"health", 0, do_health},
    {NULL, 0, NULL},
};

void bt_command(char **word, int count) {
    ops_choose(commands, word, count);
}
