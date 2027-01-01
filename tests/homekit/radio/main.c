// SPDX-License-Identifier: MIT
// Moves the values of a GATT server between Bluetooth LE and USB, for tests/homekit_ble_board.py. It only works with
// the one device whose address it got. Commands, numbers in hex; each ends with "done" and an error of ATT, 0 = none:
//   a <address>                  the device, as 12 digits
//   c                            connects: "connected"
//   s                            "service <first> <last handle> <UUID>" of each
//   h <first> <last>             "characteristic <handle of the value> <last> <properties> <UUID>" in a service
//   d <value> <last>             "descriptor <handle> <UUID>" of a characteristic
//   r <handle>                   "value <bytes>", once or several times
//   w <handle> <bytes>           writes, also more than fits into one packet
//   l 1|0                        "air <bytes> <signal in dBm>" for each advertisement and scan response
//   x                            disconnects
// At any time: "indication <handle> <bytes>", "disconnected <reason>"
#include <stdio.h>
#include <string.h>
#include "btstack.h"
#include "hardware/watchdog.h"
#include "pico/cyw43_arch.h"
#include "pico/stdlib.h"

static bd_addr_t target;
static bool known, connects, listens, working;
static hci_con_handle_t link = HCI_CON_HANDLE_INVALID;
static gatt_client_notification_t every;

static void print_hex(const uint8_t *p, uint32_t n) {
    for (uint32_t i = 0; i < n; i++)
        printf("%02x", p[i]);
}

static void done(uint8_t error) {
    printf("done %02x\n", error);
}

static void on_gatt(uint8_t type, uint16_t channel, uint8_t *p, uint16_t size) {
    gatt_client_service_t s;
    gatt_client_characteristic_t c;
    gatt_client_characteristic_descriptor_t d;
    switch (hci_event_packet_get_type(p)) {
    case GATT_EVENT_SERVICE_QUERY_RESULT:
        gatt_event_service_query_result_get_service(p, &s);
        printf("service %x %x ", s.start_group_handle, s.end_group_handle);
        print_hex(s.uuid128, 16);
        printf("\n");
        return;
    case GATT_EVENT_CHARACTERISTIC_QUERY_RESULT:
        gatt_event_characteristic_query_result_get_characteristic(p, &c);
        printf("characteristic %x %x %x ", c.value_handle, c.end_handle, c.properties);
        print_hex(c.uuid128, 16);
        printf("\n");
        return;
    case GATT_EVENT_ALL_CHARACTERISTIC_DESCRIPTORS_QUERY_RESULT:
        gatt_event_all_characteristic_descriptors_query_result_get_characteristic_descriptor(p, &d);
        printf("descriptor %x ", d.handle);
        print_hex(d.uuid128, 16);
        printf("\n");
        return;
    case GATT_EVENT_LONG_CHARACTERISTIC_VALUE_QUERY_RESULT:
        printf("value ");
        print_hex(gatt_event_long_characteristic_value_query_result_get_value(p),
                  gatt_event_long_characteristic_value_query_result_get_value_length(p));
        printf("\n");
        return;
    case GATT_EVENT_INDICATION:
        printf("indication %x ", gatt_event_indication_get_value_handle(p));
        print_hex(gatt_event_indication_get_value(p), gatt_event_indication_get_value_length(p));
        printf("\n");
        return;
    case GATT_EVENT_QUERY_COMPLETE:
        done(gatt_event_query_complete_get_att_status(p));
        return;
    }
}

static void scan(void) {
    gap_set_scan_parameters(1, 48, 48);
    gap_start_scan();
}

static void on_air(uint8_t *p) {
    bd_addr_t a;
    gap_event_advertising_report_get_address(p, a);
    if (!known || memcmp(a, target, 6))
        return;  // somebody else's
    if (listens) {
        printf("air ");
        print_hex(gap_event_advertising_report_get_data(p), gap_event_advertising_report_get_data_length(p));
        printf(" %d\n", (int8_t)gap_event_advertising_report_get_rssi(p));
    }
    if (connects) {
        connects = false;
        gap_stop_scan();
        gap_connect(target, gap_event_advertising_report_get_address_type(p));
    }
}

static void on_event(uint8_t type, uint16_t channel, uint8_t *p, uint16_t size) {
    if (type != HCI_EVENT_PACKET)
        return;
    switch (hci_event_packet_get_type(p)) {
    case BTSTACK_EVENT_STATE:
        working = btstack_event_state_get_state(p) == HCI_STATE_WORKING;
        return;
    case GAP_EVENT_ADVERTISING_REPORT:
        on_air(p);
        return;
    case HCI_EVENT_META_GAP:
        if (hci_event_gap_meta_get_subevent_code(p) != GAP_SUBEVENT_LE_CONNECTION_COMPLETE)
            return;
        if (!gap_subevent_le_connection_complete_get_status(p)) {
            link = gap_subevent_le_connection_complete_get_connection_handle(p);
            gatt_client_listen_for_characteristic_value_updates(&every, on_gatt, link, NULL);
            printf("connected\n");
        }
        done(gap_subevent_le_connection_complete_get_status(p));
        return;
    case HCI_EVENT_DISCONNECTION_COMPLETE:
        link = HCI_CON_HANDLE_INVALID;
        printf("disconnected %02x\n", hci_event_disconnection_complete_get_reason(p));
        return;
    }
}

static uint32_t from_hex(const char *text, uint8_t *to, uint32_t size) {
    uint32_t n = 0;
    for (unsigned int b; n < size && sscanf(text + 2 * n, "%2x", &b) == 1; n++)
        to[n] = b;
    return n;
}

// Returns an error of BTstack. 0 = on_gatt() gets the answer
static uint8_t ask(const char *s) {
    static uint8_t data[512];
    unsigned int a = 0, b = 0;
    int at = 0;
    sscanf(s + 1, "%x %n%x", &a, &at, &b);
    if (*s == 's')
        return gatt_client_discover_primary_services(on_gatt, link);
    if (*s == 'h') {
        gatt_client_service_t service = {.start_group_handle = a, .end_group_handle = b};
        return gatt_client_discover_characteristics_for_service(on_gatt, link, &service);
    }
    if (*s == 'd') {
        gatt_client_characteristic_t c = {.value_handle = a, .end_handle = b};
        return gatt_client_discover_characteristic_descriptors(on_gatt, link, &c);
    }
    if (*s == 'r')
        return gatt_client_read_long_value_of_characteristic_using_value_handle(on_gatt, link, a);
    uint16_t mtu = 23;
    uint32_t n = from_hex(s + 1 + at, data, sizeof data);
    gatt_client_get_mtu(link, &mtu);
    return n <= mtu - 3u ? gatt_client_write_value_of_characteristic(on_gatt, link, a, n, data)
                         : gatt_client_write_long_value_of_characteristic(on_gatt, link, a, n, data);
}

static void command(const char *s) {
    uint8_t e = 0;
    if (!working)
        e = 0xff;
    else if (*s == 'a') {
        known = from_hex(s + 2, target, 6) == 6;
        // From another test. BTstack drops what a bonded device sends before the connection is encrypted
        gap_delete_bonding(BD_ADDR_TYPE_LE_PUBLIC, target);
    } else if (*s == 'l') {
        listens = s[2] == '1';
        if (listens)
            scan();
        else
            gap_stop_scan();
    } else if (*s == 'c' && known) {
        connects = true;
        scan();
        return;
    } else if (*s == 'x' && link != HCI_CON_HANDLE_INVALID)
        e = gap_disconnect(link);
    else if (strchr("shdrw", *s) && link != HCI_CON_HANDLE_INVALID) {
        e = ask(s);
        if (!e)
            return;
    } else
        e = 0xff;
    done(e);
}

int main(void) {
    static btstack_packet_callback_registration_t events = {.callback = on_event};
    static char line[1100];
    uint32_t n = 0;
    stdio_init_all();
    watchdog_enable(8000, 1);
    if (cyw43_arch_init())
        return 1;  // the watchdog restarts
    l2cap_init();
    sm_init();
    gatt_client_init();
    hci_add_event_handler(&events);
    hci_power_control(HCI_POWER_ON);
    for (;;) {
        int c = getchar_timeout_us(1000);
        watchdog_update();
        if (c == '\n') {
            line[n] = 0;
            n = 0;
            cyw43_arch_lwip_begin();  // the lock of the driver, which BTstack runs under
            command(line);
            cyw43_arch_lwip_end();
        } else if (c >= ' ' && n < sizeof line - 1)
            line[n++] = c;
    }
}
