// SPDX-License-Identifier: MIT
// Between the files of this folder
#pragma once
#include "cyw_chip.h"
#include "btstack_config.h"
#include "btstack_event.h"
#include "btstack_run_loop.h"
#include "btstack_tlv.h"
#include "gap.h"
#include "hci.h"
#include "l2cap.h"
#include "ble/le_device_db.h"
#include "ble/sm.h"
#define CYW_NET_NO_POSIX_NAMES
#include "../cyw_bt.h"
#include "../cyw_bt_types.h"

// bt.c: slots and rings
extern bt_status_t bt_status[BT_SLOTS];
extern bt_control_t bt_control[BT_SLOTS];
extern bt_health_t bt_health;
// The Pico's side of a slot, it changes at any time
static inline uint32_t bt_rx_out(int slot) { return ((volatile bt_control_t *)&bt_control[slot])->rx_out; }
static inline uint32_t bt_tx_in(int slot) { return ((volatile bt_control_t *)&bt_control[slot])->tx_in; }
// What was written before must be there before what is written next
static inline void bt_publish(void) { __asm volatile("dmb" ::: "memory"); }
void bt_take_slot(int slot, uint32_t state, bt_ring_t rx, bt_ring_t tx);
uint32_t bt_rx_room(int slot);
void bt_rx_put(int slot, const void *data, uint32_t bytes);  // there must be room
bool bt_rx_message(int slot, const void *data, uint32_t bytes);  // false: no room, counted as lost
bool bt_tx_message(int slot, void *to, uint32_t *bytes);  // copies the next one, but does not take it
void bt_tx_done(int slot, uint32_t bytes);
static inline uint32_t bt_message_bytes(uint32_t bytes) { return 4 + ((bytes + 3) & ~3u); }

// slices.c
void bt_slices_begin(void (*work)(void));
void bt_slice(void);        // a round of the work, or the next part of it
bool bt_paused(void);       // it is in the middle
void bt_finish(void);       // every call of the Pico that uses BTstack begins with it
uint32_t bt_stack_left(void);  // bytes never used

// port.c: what BTstack needs from the platform
extern const btstack_run_loop_t bt_run_loop;
extern const hci_transport_t bt_transport;
extern const btstack_chipset_t bt_chipset;
extern const btstack_tlv_t bt_tlv;
void bt_port_step(void);
bool bt_port_idle(void);

// pairing.c
void bt_pairing_begin(const bt_setup_t *setup);
void bt_pairing_step(void);

// gatt_pico.c
void bt_gatt_step(void);

// gatt.c, see also gatt.h
void bt_gatt_begin(const char *name);
void bt_gatt_link(hci_con_handle_t handle);  // HCI_CON_HANDLE_INVALID: it has ended
// The service to advertise: type of the field (0 = none) and its bytes
uint32_t bt_gatt_first_service(uint8_t to[16], uint8_t *type);

// homekit.c
void bt_homekit_step(void);  // outside of the work of BTstack, on the large stack
bool bt_homekit_idle(void);

// rfcomm.c
void bt_rfcomm_begin(void);
void bt_rfcomm_step(void);
