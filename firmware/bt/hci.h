// SPDX-License-Identifier: MIT
// The host's side of our link layer, see hci.c
#pragma once
#include <stdint.h>

// rings: CYW_HCI_BYTES that the host shares with us; address: our public one, its lowest byte first
void hci_start(void *rings, const uint8_t address[6]);
void hci_step(void);  // takes what the host has sent
extern uint32_t hci_faults;  // packets of the host that made no sense, and events that it did not take in 0.1 s
