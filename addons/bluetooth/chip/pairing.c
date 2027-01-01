// SPDX-License-Identifier: MIT
// Connections and pairing: what BTstack wants to know from the user goes to the Pico as events in
// slot 0, the answers come back as calls. Also what others see of the device.
#include "parts.h"
#include "gatt.h"

enum { LINKS = MAX_NR_HCI_CONNECTIONS, EVENT_BYTES = 512 };
_Static_assert(EVENT_BYTES >= CYW_BT_EVENTS * (4 + sizeof(cyw_bt_event_t)), "ring too small");
enum { ASKS_NOTHING, ASKS_CONFIRM, ASKS_PASSKEY };
enum { TRIES = 3, REFUSE_MS = 60000 };  // so many failed pairings in a row, then none for some time
enum { END_MS = 200 };  // from a failed pairing to the end of the connection: the other side gets the reason first

static struct {
    bool used, classic;
    uint8_t asks, address_type;
    hci_con_handle_t handle;
    bd_addr_t address;
    bool ends;  // at end_ms
    uint32_t end_ms;
    bool paired;  // classic: done, but the key and the encryption are still to come
} links[LINKS];

static bt_setup_t own;

static int link_of(hci_con_handle_t handle) {
    for (int i = 0; i < LINKS; i++)
        if (links[i].used && links[i].handle == handle)
            return i;
    return -1;
}

static void tell(int i, uint8_t type, uint8_t error, uint32_t passkey) {
    if (i < 0)
        return;  // the connection has just ended
    cyw_bt_event_t e = {.type = type, .link = i, .classic = links[i].classic, .error = error, .passkey = passkey,
                        .address_type = links[i].address_type & 1};
    memcpy(e.address, links[i].address, 6);
    if (type == CYW_BT_PAIRED || type == CYW_BT_ENCRYPTED)
        e.authenticated = !error && gap_authenticated(links[i].handle);
    bt_rx_message(0, &e, sizeof e);
}

#if CYW_BT_BONDING
static uint32_t failures, failed_ms;

static void ask(int i, uint8_t asks, uint8_t type, uint32_t passkey) {
    if (i < 0)
        return;
    links[i].asks = asks;
    tell(i, type, 0, passkey);
}

// A Mac starts no other pairing on a connection where one has failed, so the connection ends. With a new
// one the user can try again.
static void end_soon(int i, uint32_t ms) {
    links[i].ends = true;
    links[i].end_ms = cyw_time_ms() + ms;
}

static void pairing_starts(int i) {
    if (i < 0 || failures < TRIES)
        return;
    if (cyw_time_ms() - failed_ms >= REFUSE_MS)
        failures = 0;
    else {
        tell(i, CYW_BT_PAIRED, SM_REASON_REPEATED_ATTEMPTS, 0);
        end_soon(i, 0);
    }
}

static void pairing_ended(int i, uint8_t error) {
    if (i < 0)
        return;
    links[i].asks = ASKS_NOTHING;
    if (!error)
        failures = 0;
    else if (!links[i].ends) {  // else it was refused, or this is known
        failures++;
        failed_ms = cyw_time_ms();
        end_soon(i, END_MS);
    } else
        return;
    tell(i, CYW_BT_PAIRED, error, 0);
}
#endif

void bt_pairing_step(void) {
    for (int i = 0; i < LINKS; i++)
        if (links[i].used && links[i].ends && (int32_t)(cyw_time_ms() - links[i].end_ms) >= 0) {
            links[i].ends = false;
            gap_disconnect(links[i].handle);
        }
}

static void connected(hci_con_handle_t handle, const bd_addr_t address, uint8_t address_type, bool classic) {
    for (int i = 0; i < LINKS; i++) {
        if (links[i].used)
            continue;
        links[i].used = true;
        links[i].classic = classic;
        links[i].asks = ASKS_NOTHING;
        links[i].ends = links[i].paired = false;
        links[i].handle = handle;
        links[i].address_type = address_type;
        memcpy(links[i].address, address, 6);
        tell(i, CYW_BT_CONNECTED, 0, 0);
        return;
    }
}

#ifdef ENABLE_CLASSIC
static int link_at(const uint8_t *address) {
    for (int i = 0; i < LINKS; i++)
        if (links[i].used && links[i].classic && !memcmp(links[i].address, address, 6))
            return i;
    return -1;
}

static void on_classic(uint8_t *p) {
    bd_addr_t a;
    int i;
    switch (hci_event_packet_get_type(p)) {
    case HCI_EVENT_CONNECTION_COMPLETE:
        if (hci_event_connection_complete_get_status(p))
            return;
        hci_event_connection_complete_get_bd_addr(p, a);
        connected(hci_event_connection_complete_get_connection_handle(p), a, 0, true);
        return;
    case HCI_EVENT_PIN_CODE_REQUEST:  // from before Bluetooth 2.1, not safe
        hci_event_pin_code_request_get_bd_addr(p, a);
        gap_pin_code_negative(a);
        return;
    case HCI_EVENT_USER_CONFIRMATION_REQUEST:
        reverse_bd_addr(&p[2], a);
        if (own.io == CYW_BT_DISPLAY_YES_NO)
            ask(link_at(a), ASKS_CONFIRM, CYW_BT_COMPARE, little_endian_read_32(p, 8));
        else if (own.need_passkey)
            gap_ssp_confirmation_negative(a);
        else
            gap_ssp_confirmation_response(a);
        return;
    case HCI_EVENT_USER_PASSKEY_NOTIFICATION:
        reverse_bd_addr(&p[2], a);
        tell(link_at(a), CYW_BT_SHOW, 0, little_endian_read_32(p, 8));
        return;
    case HCI_EVENT_USER_PASSKEY_REQUEST:
        reverse_bd_addr(&p[2], a);
        ask(link_at(a), ASKS_PASSKEY, CYW_BT_ENTER, 0);
        return;
    case GAP_EVENT_PAIRING_STARTED:
        pairing_starts(link_of(gap_event_pairing_started_get_con_handle(p)));
        return;
    case GAP_EVENT_PAIRING_COMPLETE:
        i = link_of(gap_event_pairing_complete_get_con_handle(p));
        if (i >= 0 && !gap_event_pairing_complete_get_status(p))
            links[i].paired = true;
        else
            pairing_ended(i, gap_event_pairing_complete_get_status(p));
        return;
    case HCI_EVENT_ENCRYPTION_CHANGE:
        i = link_of(hci_event_encryption_change_get_connection_handle(p));
        if (i < 0 || !links[i].classic)
            return;
        if (links[i].paired)
            pairing_ended(i, hci_event_encryption_change_get_status(p));
        else
            tell(i, CYW_BT_ENCRYPTED, hci_event_encryption_change_get_status(p), 0);
        links[i].paired = false;
        return;
    }
}
#endif

static void on_hci(uint8_t type, uint16_t channel, uint8_t *p, uint16_t bytes) {
    bd_addr_t a;
    hci_con_handle_t handle;
    if (type != HCI_EVENT_PACKET)
        return;
    switch (hci_event_packet_get_type(p)) {
    case HCI_EVENT_META_GAP:
        if (hci_event_gap_meta_get_subevent_code(p) != GAP_SUBEVENT_LE_CONNECTION_COMPLETE ||
            gap_subevent_le_connection_complete_get_status(p))
            return;
        gap_subevent_le_connection_complete_get_peer_address(p, a);
        handle = gap_subevent_le_connection_complete_get_connection_handle(p);
        connected(handle, a, gap_subevent_le_connection_complete_get_peer_address_type(p), false);
        bt_gatt_link(handle);
        return;
    case HCI_EVENT_DISCONNECTION_COMPLETE: {
        int i = link_of(hci_event_disconnection_complete_get_connection_handle(p));
        if (i < 0)
            return;
        tell(i, CYW_BT_DISCONNECTED, hci_event_disconnection_complete_get_reason(p), 0);
        if (!links[i].classic)
            bt_gatt_link(HCI_CON_HANDLE_INVALID);
        links[i].used = false;
        return;
    }
    }
#ifdef ENABLE_CLASSIC
    on_classic(p);
#endif
}

#if CYW_BT_BONDING
static void on_sm(uint8_t type, uint16_t channel, uint8_t *p, uint16_t bytes) {
    if (type != HCI_EVENT_PACKET)
        return;
    switch (hci_event_packet_get_type(p)) {
    case SM_EVENT_PAIRING_STARTED:
        pairing_starts(link_of(sm_event_pairing_started_get_handle(p)));
        return;
    case SM_EVENT_JUST_WORKS_REQUEST:
        if (own.need_passkey)
            sm_bonding_decline(sm_event_just_works_request_get_handle(p));
        else
            sm_just_works_confirm(sm_event_just_works_request_get_handle(p));
        return;
    case SM_EVENT_NUMERIC_COMPARISON_REQUEST:
        ask(link_of(sm_event_numeric_comparison_request_get_handle(p)), ASKS_CONFIRM, CYW_BT_COMPARE,
            sm_event_numeric_comparison_request_get_passkey(p));
        return;
    case SM_EVENT_PASSKEY_DISPLAY_NUMBER:
        tell(link_of(sm_event_passkey_display_number_get_handle(p)), CYW_BT_SHOW, 0,
             sm_event_passkey_display_number_get_passkey(p));
        return;
    case SM_EVENT_PASSKEY_INPUT_NUMBER:
        ask(link_of(sm_event_passkey_input_number_get_handle(p)), ASKS_PASSKEY, CYW_BT_ENTER, 0);
        return;
    case SM_EVENT_PAIRING_COMPLETE: {
        uint8_t status = sm_event_pairing_complete_get_status(p);
        if (status == ERROR_CODE_AUTHENTICATION_FAILURE)
            status = sm_event_pairing_complete_get_reason(p);
        pairing_ended(link_of(sm_event_pairing_complete_get_handle(p)), status);
        return;
    }
    case SM_EVENT_REENCRYPTION_COMPLETE:
        tell(link_of(sm_event_reencryption_complete_get_handle(p)), CYW_BT_ENCRYPTED,
             sm_event_reencryption_complete_get_status(p), 0);
        return;
    }
}
#endif

void bt_pairing_begin(const bt_setup_t *setup) {
    static uint8_t ring[EVENT_BYTES] __attribute__((aligned(4)));
    static btstack_packet_callback_registration_t hci = {.callback = on_hci};
    own = *setup;
    bt_take_slot(0, BT_CONNECTED, (bt_ring_t){(uint32_t)ring, sizeof ring}, (bt_ring_t){0});
    hci_add_event_handler(&hci);
    gap_set_max_number_peripheral_connections(1);
#if CYW_BT_BONDING
    static btstack_packet_callback_registration_t sm = {.callback = on_sm};
    // The numbers of BTstack are the same for LE and classic
    static const uint8_t io[] = {
        [CYW_BT_NO_INPUT_OUTPUT] = IO_CAPABILITY_NO_INPUT_NO_OUTPUT,
        [CYW_BT_DISPLAY] = IO_CAPABILITY_DISPLAY_ONLY,
        [CYW_BT_DISPLAY_YES_NO] = IO_CAPABILITY_DISPLAY_YES_NO,
        [CYW_BT_KEYBOARD] = IO_CAPABILITY_KEYBOARD_ONLY,
    };
    sm_init();
    sm_add_event_handler(&sm);
    sm_set_io_capabilities(io[own.io]);
    bool passkey = own.io != CYW_BT_NO_INPUT_OUTPUT;
    sm_set_authentication_requirements(SM_AUTHREQ_BONDING | SM_AUTHREQ_SECURE_CONNECTION |
                                       (passkey ? SM_AUTHREQ_MITM_PROTECTION : 0));
    // Who has listened to the older way with a passkey can find the key out
    sm_set_secure_connections_only_mode(own.need_passkey);
#endif
#ifdef ENABLE_CLASSIC
    gap_set_local_name(own.name);
    gap_set_class_of_device(own.class_of_device);
    gap_ssp_set_io_capability(io[own.io]);
    gap_ssp_set_auto_accept(0);
    gap_ssp_set_authentication_requirement(passkey ? SSP_IO_AUTHREQ_MITM_PROTECTION_REQUIRED_GENERAL_BONDING
                                                   : SSP_IO_AUTHREQ_MITM_PROTECTION_NOT_REQUIRED_GENERAL_BONDING);
    gap_set_security_level(own.need_passkey ? LEVEL_3 : LEVEL_2);
    gap_set_page_scan_activity(0x100, 0x12);  // computers that page for a short time find it too
#endif
}

CYW_CALL(int, bt_answer, uint32_t link, uint32_t what, uint32_t passkey) {
    bt_finish();
    if (link >= LINKS || !links[link].used)
        return -ENOTCONN;
    hci_con_handle_t handle = links[link].handle;
    if (what == BT_DISCONNECT)
        return gap_disconnect(handle) ? -ENOTCONN : 0;
    if (what == BT_PAIR && CYW_BT_BONDING) {
#ifdef ENABLE_CLASSIC
        if (links[link].classic)
            gap_request_security_level(handle, own.need_passkey ? LEVEL_3 : LEVEL_2);
        else
#endif
            sm_request_pairing(handle);
        return 0;
    }
#if CYW_BT_BONDING
    uint8_t asks = links[link].asks;
    if (asks == ASKS_NOTHING || (what == BT_CONFIRM && asks != ASKS_CONFIRM) ||
        (what == BT_PASSKEY && asks != ASKS_PASSKEY))
        return -EINVAL;
    links[link].asks = ASKS_NOTHING;
#ifdef ENABLE_CLASSIC
    if (links[link].classic) {
        const uint8_t *address = links[link].address;
        if (what == BT_PASSKEY)
            gap_ssp_passkey_response(address, passkey);
        else if (what == BT_CONFIRM)
            gap_ssp_confirmation_response(address);
        else if (asks == ASKS_CONFIRM)
            gap_ssp_confirmation_negative(address);
        else
            gap_ssp_passkey_negative(address);
        return 0;
    }
#endif
    if (what == BT_PASSKEY)
        sm_passkey_input(handle, passkey);
    else if (what == BT_CONFIRM)
        sm_numeric_comparison_confirm(handle);
    else
        sm_bonding_decline(handle);
    return 0;
#else
    return -EOPNOTSUPP;
#endif
}

// Fields of an advertisement: length, type, data
static uint8_t field(uint8_t *to, uint8_t at, uint8_t type, const void *data, uint32_t bytes) {
    to[at] = bytes + 1;
    to[at + 1] = type;
    memcpy(to + at + 2, data, bytes);
    return at + 2 + bytes;
}

CYW_CALL(void, bt_advertise, bool on) {
    bt_finish();
    if (!on) {
        gap_advertisements_enable(false);
        return;
    }
    uint8_t data[31], answer[31], flags = own.classic ? 0x02 : 0x06, type, service[16];
    uint8_t n = field(data, 0, 0x01, &flags, 1);
    uint32_t bytes = bt_gatt_first_service(service, &type);
    if (bytes)
        n = field(data, n, type, service, bytes);
    bt_gatt_advertise(data, n, answer, field(answer, 0, 0x09, own.name, strlen(own.name)), 100);
}

CYW_CALL(int, bt_discoverable, bool on) {
    bt_finish();
#ifdef ENABLE_CLASSIC
    if (own.classic) {
        gap_connectable_control(on);
        gap_discoverable_control(on);
        return 0;
    }
#endif
    return -EOPNOTSUPP;
}

CYW_CALL(void, bt_forget_bonds) {
    bt_finish();
#if CYW_BT_BONDING
    for (int i = 0; i < NVM_NUM_DEVICE_DB_ENTRIES; i++) {
        int type = BD_ADDR_TYPE_UNKNOWN;
        bd_addr_t address;
        le_device_db_info(i, &type, address, NULL);
        if (type != BD_ADDR_TYPE_UNKNOWN)
            gap_delete_bonding(type, address);
    }
#endif
#ifdef ENABLE_CLASSIC
    gap_delete_all_link_keys();
#endif
}
