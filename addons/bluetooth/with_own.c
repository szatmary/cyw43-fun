// SPDX-License-Identifier: MIT
// Bluetooth in the chip program of the sockets, next to our own Wi-Fi firmware (CYW_NET_BARE). The vendor's firmware for
// Bluetooth runs on its own CPU as always; the packets between it and the chip program are in the memory of the program.
#define CYW_NET_NO_POSIX_NAMES
#include <string.h>
#include "cyw_net.h"
#include "cyw/bluetooth.h"
#include "program.h"

int cyw_bt_program_start(uint8_t address[6]) {
    cyw_net_info_t info;
    int e = cyw_net_start();
    if (e)
        return e;
    if (cyw_net_info(&info))
        return CYW_E_BUS;
    memcpy(address, info.mac, 6);
    address[5]++;  // next to the one of Wi-Fi, as the vendor does it
    return cyw_bt_firmware(cyw_net_chip_bt_hci);
}
