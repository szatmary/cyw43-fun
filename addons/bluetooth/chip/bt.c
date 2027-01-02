// SPDX-License-Identifier: MIT
// Bluetooth in the chip: slots with rings that the Pico uses as file descriptors, the start of
// BTstack, and its share of the main loop.
#include "parts.h"
#include "bt.h"
#include "btstack_memory.h"
#if CYW_BT_BONDING
#include "btstack_crypto.h"
#include "ble/le_device_db_tlv.h"
#endif
#ifdef ENABLE_CLASSIC
#include "classic/btstack_link_key_db_tlv.h"
#endif

CYW_SHARED(bt_status_t, bt_status[BT_SLOTS]);
CYW_SHARED(bt_control_t, bt_control[BT_SLOTS]);
CYW_SHARED(bt_health_t, bt_health);
CYW_SHARED(uint32_t, bt_working);  // BTstack and the firmware are ready

static bool started;
static bt_control_t seen[BT_SLOTS];  // what the last bt_loop() worked with

// ---- Slots --------------------------------------------------------------------------------------

// The indexes of the Pico go on from where the last user of the slot stopped; ours start there
void bt_take_slot(int slot, uint32_t state, bt_ring_t rx, bt_ring_t tx) {
    bt_status[slot] = (bt_status_t){.rx_in = bt_rx_out(slot), .tx_out = bt_tx_in(slot), .rx = rx, .tx = tx};
    bt_publish();
    bt_status[slot].state = state;
}

uint32_t bt_rx_room(int slot) {
    return bt_status[slot].rx.size - (bt_status[slot].rx_in - bt_rx_out(slot));
}

static void rx_write(int slot, uint32_t count, const void *from, uint32_t bytes) {
    bt_ring_t r = bt_status[slot].rx;
    uint32_t at = count % r.size, first = btstack_min(bytes, r.size - at);
    memcpy((uint8_t *)r.at + at, from, first);
    memcpy((uint8_t *)r.at, (const uint8_t *)from + first, bytes - first);
}

void bt_rx_put(int slot, const void *data, uint32_t bytes) {
    uint32_t in = bt_status[slot].rx_in;
    rx_write(slot, in, data, bytes);
    bt_publish();
    bt_status[slot].rx_in = in + bytes;
}

bool bt_rx_message(int slot, const void *data, uint32_t bytes) {
    uint32_t in = bt_status[slot].rx_in;
    if (bt_rx_room(slot) < bt_message_bytes(bytes)) {
        bt_status[slot].lost++;
        return false;
    }
    rx_write(slot, in, &bytes, 4);
    rx_write(slot, in + 4, data, bytes);
    bt_publish();
    bt_status[slot].rx_in = in + bt_message_bytes(bytes);
    return true;
}

bool bt_tx_message(int slot, void *to, uint32_t *bytes) {
    bt_ring_t r = bt_status[slot].tx;
    uint32_t out = bt_status[slot].tx_out;
    uint32_t there = bt_tx_in(slot) - out;
    if (!there)
        return false;
    *bytes = *(uint32_t *)(r.at + out % r.size);
    if (*bytes > bt_status[slot].longest || bt_message_bytes(*bytes) > there) {  // the Pico never writes that
        bt_status[slot].lost++;
        bt_tx_done(slot, there);  // where the next one begins is not known
        return false;
    }
    uint32_t at = (out + 4) % r.size, first = btstack_min(*bytes, r.size - at);
    memcpy(to, (uint8_t *)r.at + at, first);
    memcpy((uint8_t *)to + first, (uint8_t *)r.at, *bytes - first);
    return true;
}

void bt_tx_done(int slot, uint32_t bytes) {
    bt_publish();
    bt_status[slot].tx_out += bytes;
}

// ---- Start --------------------------------------------------------------------------------------

#if CYW_BT_BONDING
static void on_random(void *unused) {
    bt_working = true;
}

// Pairing needs a key pair, which takes long to compute. It should not fall into a connection: BTstack
// has just asked for it, and answers requests in their order. So with the answer to this one it is there.
static void on_event(uint8_t type, uint16_t channel, uint8_t *packet, uint16_t bytes) {
    static btstack_crypto_random_t request;
    static uint8_t random[2];
    if (type == HCI_EVENT_PACKET && hci_event_packet_get_type(packet) == BTSTACK_EVENT_STATE &&
        btstack_event_state_get_state(packet) == HCI_STATE_WORKING)
        btstack_crypto_random_generate(&request, random, sizeof random, on_random, NULL);
}
#else
static void on_event(uint8_t type, uint16_t channel, uint8_t *packet, uint16_t bytes) {
    if (type == HCI_EVENT_PACKET && hci_event_packet_get_type(packet) == BTSTACK_EVENT_STATE)
        bt_working = btstack_event_state_get_state(packet) == HCI_STATE_WORKING;
}
#endif

static void work(void);

// The Pico has started the firmware and loaded bt_keys
CYW_CALL(int, bt_begin, const bt_setup_t *setup) {
    static btstack_packet_callback_registration_t events = {.callback = on_event};
    if (started)
        return -EALREADY;
    if (!memchr(setup->name, 0, BT_NAME_MAX + 1) || setup->io > CYW_BT_KEYBOARD)
        return -EINVAL;
    btstack_memory_init();
    btstack_run_loop_init(&bt_run_loop);
    hci_init(&bt_transport, NULL);
    hci_set_chipset(&bt_chipset);
    bd_addr_t address;
    memcpy(address, setup->address, sizeof address);
    hci_set_bd_addr(address);
#if CYW_BT_BONDING
    btstack_tlv_set_instance(&bt_tlv, NULL);
    le_device_db_tlv_configure(&bt_tlv, NULL);
#endif
#ifdef ENABLE_CLASSIC
    hci_set_link_key_db(btstack_link_key_db_tlv_get_instance(&bt_tlv, NULL));
#endif
    l2cap_init();
    bt_pairing_begin(setup);
    hci_add_event_handler(&events);  // after the one of sm.c, see on_event()
    bt_gatt_begin(setup->name);
#ifdef ENABLE_CLASSIC
    if (setup->classic)
        bt_rfcomm_begin();
#endif
    bt_slices_begin(work);
    started = true;
    return -hci_power_control(HCI_POWER_ON);
}

// ---- Main loop ----------------------------------------------------------------------------------

static void work(void) {
    for (int i = 0; i < BT_SLOTS; i++)
        seen[i] = (bt_control_t){bt_rx_out(i), bt_tx_in(i)};
    bt_port_step();
    bt_pairing_step();
    bt_gatt_step();
#ifdef ENABLE_CLASSIC
    bt_rfcomm_step();
#endif
}

void bt_loop(void) {
    if (!started)
        return;
    bool working = bt_working;
    uint32_t start = cyw_time_us();
    bt_slice();
#if CYW_BT_HOMEKIT
    bt_homekit_step();
#endif
    uint32_t *longest = working ? &bt_health.longest_us : &bt_health.start_us;
    *longest = btstack_max(*longest, cyw_time_us() - start);
    bt_health.stack_left = bt_stack_left();
}

bool bt_idle(void) {
    if (!started)
        return true;
    if (bt_paused() || !bt_port_idle())
        return false;
#if CYW_BT_HOMEKIT
    if (!bt_homekit_idle())
        return false;
#endif
    for (int i = 0; i < BT_SLOTS; i++)
        if (bt_status[i].state != BT_FREE && (seen[i].rx_out != bt_rx_out(i) || seen[i].tx_in != bt_tx_in(i)))
            return false;
    return true;
}
