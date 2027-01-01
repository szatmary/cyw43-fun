// SPDX-License-Identifier: MIT
// With CYW_BT_BONDING off: in place of BTstack's Security Manager and its list of bonded devices. Nobody
// answers the other side if it wants to pair, and the connection goes on without encryption.
#include "parts.h"

void sm_add_event_handler(btstack_packet_callback_registration_t *handler) {}

int sm_le_device_index(hci_con_handle_t link) {
    return -1;
}

void sm_request_pairing(hci_con_handle_t link) {}

int le_device_db_max_count(void) {
    return 0;
}

void le_device_db_info(int index, int *type, bd_addr_t address, sm_key_t irk) {}

bool gap_reconnect_security_setup_active(hci_con_handle_t link) {
    return false;
}

void gap_advertisements_set_params(uint16_t shortest, uint16_t longest, uint8_t type, uint8_t to_type, bd_addr_t to,
                                   uint8_t channels, uint8_t filter) {
    hci_le_advertisements_set_params(shortest, longest, type, to_type, to, channels, filter);
}
