// SPDX-License-Identifier: MIT
// The other side for tests/wifi_bt: LE central and classic client. It connects to one address only.
// Lines over USB; every answer and event is a line.
//   @28cdc10840e3  the device to work with. Needed first
//   i0 to i4       what this side has: 0 display, 1 display and yes/no, 2 keyboard, 3 nothing, 4 keyboard and display
//   c              LE: look for the device, connect, find the characteristics        q  the same, and count advertisements for 3 s
//   p              ask for pairing          y n            the numbers are the same or not
//   k123456        passkey                  f              forget the keys of the device
//   r2             read characteristic 2    w0hello        write it      s1  subscribe      W200  write so many bytes
//   C              classic: inquiry, look up the serial port, connect it            thello  send to the serial port
//   T20000         send so many bytes and check the echo                            x  disconnect
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "btstack.h"
#include "hardware/watchdog.h"
#include "pico/cyw43_arch.h"
#include "pico/stdlib.h"

static const uint8_t service[16] = {0x6e, 0x40, 0, 1, 0xb5, 0xa3, 0xf3, 0x93, 0xe0, 0xa9, 0xe5, 0x0e, 0x24, 0xdc, 0xca, 0x9e};
static bd_addr_t target;
static bool known, want_le, want_classic, counting, working;
static uint32_t seen;
static hci_con_handle_t le = HCI_CON_HANDLE_INVALID, acl = HCI_CON_HANDLE_INVALID;
static gatt_client_service_t the_service;
static gatt_client_characteristic_t found[4];
static gatt_client_notification_t notification;
static int count;
static enum { NOTHING, SERVICES, CHARACTERISTICS, OTHER } doing;
static uint16_t serial;
static uint8_t serial_channel;
static uint32_t to_send, sent, echoed, wrong;

static void on_gatt(uint8_t type, uint16_t channel, uint8_t *p, uint16_t size) {
    switch (hci_event_packet_get_type(p)) {
    case GATT_EVENT_SERVICE_QUERY_RESULT:
        gatt_event_service_query_result_get_service(p, &the_service);
        return;
    case GATT_EVENT_CHARACTERISTIC_QUERY_RESULT:
        if (count < 4)
            gatt_event_characteristic_query_result_get_characteristic(p, &found[count++]);
        return;
    case GATT_EVENT_CHARACTERISTIC_VALUE_QUERY_RESULT:
    case GATT_EVENT_LONG_CHARACTERISTIC_VALUE_QUERY_RESULT: {
        bool is_long = p[0] == GATT_EVENT_LONG_CHARACTERISTIC_VALUE_QUERY_RESULT;
        int n = is_long ? gatt_event_long_characteristic_value_query_result_get_value_length(p)
                        : gatt_event_characteristic_value_query_result_get_value_length(p);
        const uint8_t *v = is_long ? gatt_event_long_characteristic_value_query_result_get_value(p)
                                   : gatt_event_characteristic_value_query_result_get_value(p);
        printf("value %d bytes \"%.*s\"\n", n, n, v);
        return;
    }
    case GATT_EVENT_NOTIFICATION: {
        int n = gatt_event_notification_get_value_length(p);
        printf("notification %d bytes \"%.*s\"\n", n, n, gatt_event_notification_get_value(p));
        return;
    }
    case GATT_EVENT_MTU:
        printf("mtu %d\n", gatt_event_mtu_get_MTU(p));
        return;
    case GATT_EVENT_QUERY_COMPLETE: {
        uint8_t e = gatt_event_query_complete_get_att_status(p);
        if (doing == SERVICES && !e) {
            count = 0;
            doing = CHARACTERISTICS;
            gatt_client_discover_characteristics_for_service(on_gatt, le, &the_service);
            return;
        }
        if (doing == CHARACTERISTICS)
            printf("characteristics %d, error 0x%02x\n", count, e);
        else
            printf("done, error 0x%02x\n", e);
        doing = NOTHING;
    }
    }
}

static void on_serial(uint8_t type, uint16_t channel, uint8_t *p, uint16_t size) {
    if (type == RFCOMM_DATA_PACKET) {
        if (!to_send) {
            printf("serial port %d bytes \"%.*s\"\n", size, size, p);
            return;
        }
        for (int i = 0; i < size; i++)
            wrong += p[i] != (uint8_t)(echoed++ * 7);
        if (echoed == to_send) {
            printf("echo of %lu bytes, %lu wrong\n", echoed, wrong);
            to_send = 0;
        }
        return;
    }
    switch (hci_event_packet_get_type(p)) {
    case RFCOMM_EVENT_CHANNEL_OPENED:
        if (rfcomm_event_channel_opened_get_status(p))
            printf("serial port: error 0x%02x\n", rfcomm_event_channel_opened_get_status(p));
        else {
            serial = rfcomm_event_channel_opened_get_rfcomm_cid(p);
            printf("serial port open, frame %d\n", rfcomm_event_channel_opened_get_max_frame_size(p));
        }
        return;
    case RFCOMM_EVENT_CAN_SEND_NOW: {
        uint8_t b[300];
        uint32_t n = btstack_min(to_send - sent, sizeof b);
        for (uint32_t i = 0; i < n; i++)
            b[i] = (sent + i) * 7;
        if (n && !rfcomm_send(serial, b, n))
            sent += n;
        if (sent < to_send)
            rfcomm_request_can_send_now_event(serial);
        return;
    }
    case RFCOMM_EVENT_CHANNEL_CLOSED:
        serial = 0;
        printf("serial port closed\n");
        return;
    }
}

static void on_sdp(uint8_t type, uint16_t channel, uint8_t *p, uint16_t size) {
    switch (hci_event_packet_get_type(p)) {
    case SDP_EVENT_QUERY_RFCOMM_SERVICE:
        serial_channel = sdp_event_query_rfcomm_service_get_rfcomm_channel(p);
        return;
    case SDP_EVENT_QUERY_COMPLETE:
        printf("service list: error 0x%02x, channel %d\n", sdp_event_query_complete_get_status(p), serial_channel);
        if (serial_channel)
            rfcomm_create_channel(on_serial, target, serial_channel, NULL);
        return;
    }
}

static void on_event(uint8_t type, uint16_t channel, uint8_t *p, uint16_t size) {
    bd_addr_t a;
    if (type != HCI_EVENT_PACKET)
        return;
    switch (hci_event_packet_get_type(p)) {
    case BTSTACK_EVENT_STATE:
        working = btstack_event_state_get_state(p) == HCI_STATE_WORKING;
        if (working) {
            gap_local_bd_addr(a);
            printf("ready %s\n", bd_addr_to_str(a));
        }
        return;
    case GAP_EVENT_ADVERTISING_REPORT:
        gap_event_advertising_report_get_address(p, a);
        if (!known || memcmp(a, target, 6))
            return;  // somebody else's
        seen++;
        if (!want_le)
            return;
        want_le = false;
        gap_stop_scan();
        printf("found %s, signal %d, type %d\n", bd_addr_to_str(a), (int8_t)gap_event_advertising_report_get_rssi(p),
               gap_event_advertising_report_get_address_type(p));
        gap_connect(target, gap_event_advertising_report_get_address_type(p));
        return;
    case HCI_EVENT_META_GAP:
        if (hci_event_gap_meta_get_subevent_code(p) != GAP_SUBEVENT_LE_CONNECTION_COMPLETE)
            return;
        printf("connected, error 0x%02x, interval %d, timeout %d\n", gap_subevent_le_connection_complete_get_status(p),
               gap_subevent_le_connection_complete_get_conn_interval(p), gap_subevent_le_connection_complete_get_supervision_timeout(p));
        if (gap_subevent_le_connection_complete_get_status(p))
            return;
        le = gap_subevent_le_connection_complete_get_connection_handle(p);
        doing = SERVICES;
        gatt_client_discover_primary_services_by_uuid128(on_gatt, le, service);
        return;
    case GAP_EVENT_INQUIRY_RESULT:
        gap_event_inquiry_result_get_bd_addr(p, a);
        if (!want_classic || memcmp(a, target, 6))
            return;
        want_classic = false;
        printf("found %s, class %06lx\n", bd_addr_to_str(a), gap_event_inquiry_result_get_class_of_device(p));
        gap_inquiry_stop();
        serial_channel = 0;
        sdp_client_query_rfcomm_channel_and_name_for_uuid(on_sdp, target, BLUETOOTH_SERVICE_CLASS_SERIAL_PORT);
        return;
    case GAP_EVENT_INQUIRY_COMPLETE:
        if (want_classic)
            printf("not found\n");
        want_classic = false;
        return;
    case HCI_EVENT_CONNECTION_COMPLETE:
        acl = hci_event_connection_complete_get_connection_handle(p);
        printf("classic connected, error 0x%02x\n", hci_event_connection_complete_get_status(p));
        return;
    case HCI_EVENT_DISCONNECTION_COMPLETE:
        printf("disconnected, reason 0x%02x\n", hci_event_disconnection_complete_get_reason(p));
        if (hci_event_disconnection_complete_get_connection_handle(p) == le)
            le = HCI_CON_HANDLE_INVALID;
        else
            acl = HCI_CON_HANDLE_INVALID;
        doing = NOTHING;
        return;
    case HCI_EVENT_USER_CONFIRMATION_REQUEST:
        printf("classic compare %06lu\n", hci_event_user_confirmation_request_get_numeric_value(p));
        return;
    case HCI_EVENT_USER_PASSKEY_REQUEST:
        printf("classic enter\n");
        return;
    case HCI_EVENT_USER_PASSKEY_NOTIFICATION:
        printf("classic show %06lu\n", little_endian_read_32(p, 8));
        return;
    case GAP_EVENT_PAIRING_COMPLETE:
        printf("classic paired, error 0x%02x\n", gap_event_pairing_complete_get_status(p));
        return;
    case HCI_EVENT_ENCRYPTION_CHANGE:
        printf("encryption %d, error 0x%02x\n", hci_event_encryption_change_get_encryption_enabled(p), hci_event_encryption_change_get_status(p));
        return;
    }
}

static void on_sm(uint8_t type, uint16_t channel, uint8_t *p, uint16_t size) {
    if (type != HCI_EVENT_PACKET)
        return;
    switch (hci_event_packet_get_type(p)) {
    case SM_EVENT_JUST_WORKS_REQUEST:
        printf("just works\n");
        sm_just_works_confirm(sm_event_just_works_request_get_handle(p));
        return;
    case SM_EVENT_NUMERIC_COMPARISON_REQUEST:
        printf("compare %06lu\n", sm_event_numeric_comparison_request_get_passkey(p));
        return;
    case SM_EVENT_PASSKEY_DISPLAY_NUMBER:
        printf("show %06lu\n", sm_event_passkey_display_number_get_passkey(p));
        return;
    case SM_EVENT_PASSKEY_INPUT_NUMBER:
        printf("enter\n");
        return;
    case SM_EVENT_PAIRING_COMPLETE:
        printf("paired, error 0x%02x, reason 0x%02x\n", sm_event_pairing_complete_get_status(p), sm_event_pairing_complete_get_reason(p));
        return;
    case SM_EVENT_REENCRYPTION_COMPLETE:
        printf("encrypted again, error 0x%02x\n", sm_event_reencryption_complete_get_status(p));
        return;
    }
}

// Of the HCI traffic only what belongs to encryption with saved keys, and the SMP and ATT packets
static void trace(uint8_t type, uint8_t in, uint8_t *p, uint16_t size) {
    bool encryption = type == HCI_COMMAND_DATA_PACKET && little_endian_read_16(p, 0) == 0x2019;
    bool changed = type == HCI_EVENT_PACKET && p[0] == HCI_EVENT_ENCRYPTION_CHANGE;
    bool smp = type == HCI_ACL_DATA_PACKET && size > 8 && p[6] == 6, att = type == HCI_ACL_DATA_PACKET && size > 8 && p[6] == 4;
    if (!encryption && !changed && !smp && !att)
        return;
    printf("%s %s", in ? "<" : ">", encryption ? "start encryption" : changed ? "encryption change" : smp ? "SMP" : "ATT");
    for (int i = smp || att ? 8 : 2; i < (encryption ? 5 : btstack_min(size, 20)); i++)  // without the key
        printf(" %02x", p[i]);
    printf("\n");
}

static void no_message(int level, const char *format, va_list arguments) {}

static void forget(void) {
    for (int i = 0; i < le_device_db_max_count(); i++) {
        int t = BD_ADDR_TYPE_UNKNOWN;
        bd_addr_t a;
        le_device_db_info(i, &t, a, NULL);
        if (t != BD_ADDR_TYPE_UNKNOWN)
            gap_delete_bonding(t, a);
    }
    gap_drop_link_key_for_bd_addr(target);
    printf("forgotten\n");
}

static void result(uint8_t e) {
    if (e)
        printf("refused here, error 0x%02x\n", e);
    else
        doing = OTHER;
}

static void command(char *s) {
    static uint8_t big[512];
    unsigned int b[6];
    int i = s[1] - '0', n = atoi(s + 1);
    gatt_client_characteristic_t *c = i >= 0 && i < count ? &found[i] : NULL;
    if (*s == '@') {
        known = sscanf(s + 1, "%2x%2x%2x%2x%2x%2x", b, b + 1, b + 2, b + 3, b + 4, b + 5) == 6;
        for (int k = 0; k < 6; k++)
            target[k] = b[k];
        printf("device %s\n", known ? bd_addr_to_str(target) : "?");
        return;
    }
    if (!known || !working) {
        printf("no device, or not ready\n");
        return;
    }
    if (strchr("rws", *s) && (!c || le == HCI_CON_HANDLE_INVALID)) {
        printf("no such characteristic\n");
        return;
    }
    switch (*s) {
    case 'i':
        sm_set_io_capabilities(i);
        sm_set_authentication_requirements(SM_AUTHREQ_BONDING | SM_AUTHREQ_SECURE_CONNECTION | (i == 3 ? 0 : SM_AUTHREQ_MITM_PROTECTION));
        gap_ssp_set_io_capability(i == 4 ? 1 : i);
        gap_ssp_set_authentication_requirement(i == 3 ? 4 : 5);
        printf("io %d\n", i);
        return;
    case 'q':
        seen = 0;
        gap_set_scan_parameters(1, 48, 48);
        gap_start_scan();
        counting = true;
        return;
    case 'c':
        want_le = true;
        gap_set_scan_parameters(1, 48, 48);
        gap_start_scan();
        return;
    case 'p': sm_request_pairing(le); return;
    case 'y':
    case 'n':
        if (le != HCI_CON_HANDLE_INVALID) {
            if (*s == 'y')
                sm_numeric_comparison_confirm(le);
            else
                sm_bonding_decline(le);
        } else if (*s == 'y')
            gap_ssp_confirmation_response(target);
        else
            gap_ssp_confirmation_negative(target);
        return;
    case 'k':
        if (le != HCI_CON_HANDLE_INVALID)
            sm_passkey_input(le, n);
        else
            gap_ssp_passkey_response(target, n);
        return;
    case 'f': forget(); return;
    case 'r': result(c->properties & ATT_PROPERTY_READ ? gatt_client_read_long_value_of_characteristic(on_gatt, le, c) : 0xff); return;
    case 'w': result(gatt_client_write_value_of_characteristic(on_gatt, le, c->value_handle, strlen(s + 2), (uint8_t *)memcpy(big, s + 2, strlen(s + 2)))); return;
    case 'W':
        memset(big, 'L', sizeof big);
        result(gatt_client_write_long_value_of_characteristic(on_gatt, le, found[0].value_handle, n, big));
        return;
    case 's':
        gatt_client_listen_for_characteristic_value_updates(&notification, on_gatt, le, c);
        result(gatt_client_write_client_characteristic_configuration(on_gatt, le, c, GATT_CLIENT_CHARACTERISTICS_CONFIGURATION_NOTIFICATION));
        return;
    case 'C':
        want_classic = true;
        gap_inquiry_start(6);
        return;
    case 't':
        to_send = 0;
        rfcomm_send(serial, (uint8_t *)s + 1, strlen(s + 1));
        return;
    case 'T':
        to_send = n;
        sent = echoed = wrong = 0;
        rfcomm_request_can_send_now_event(serial);
        return;
    case 'x':
        if (le != HCI_CON_HANDLE_INVALID)
            gap_disconnect(le);
        if (acl != HCI_CON_HANDLE_INVALID)
            gap_disconnect(acl);
        return;
    default: printf("?\n");
    }
}

int main(void) {
    static btstack_packet_callback_registration_t hci = {.callback = on_event}, sm = {.callback = on_sm};
    char line[256];
    int n = 0;
    stdio_init_all();
    watchdog_enable(8000, 1);
    if (cyw43_arch_init())
        return 1;
    l2cap_init();
    rfcomm_init();
    sdp_init();
    sm_init();
    gatt_client_init();
    gap_set_local_name("cyw43-fun peer");
    static const hci_dump_t dump = {.log_packet = trace, .log_message = no_message};
    hci_dump_init(&dump);
    hci_add_event_handler(&hci);
    sm_add_event_handler(&sm);
    gap_ssp_set_auto_accept(0);
    gap_set_security_level(LEVEL_2);
    hci_power_control(HCI_POWER_ON);
    absolute_time_t count_end = 0;
    for (;;) {
        int c = getchar_timeout_us(10000);
        watchdog_update();
        cyw43_arch_lwip_begin();  // the lock of the driver, which BTstack runs under
        if (c == '\n') {
            line[n] = 0;
            n = 0;
            command(line);
            if (counting)
                count_end = make_timeout_time_ms(3000);
        } else if (c >= ' ' && n < (int)sizeof line - 1)
            line[n++] = c;
        if (counting && time_reached(count_end)) {
            counting = false;
            gap_stop_scan();
            printf("%lu advertisements\n", seen);
        }
        cyw43_arch_lwip_end();
    }
}
