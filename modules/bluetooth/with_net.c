// SPDX-License-Identifier: MIT
// Bluetooth in the chip program of modules/net, next to the Wi-Fi firmware
#include "pico/cyw43_arch.h"
#define CYW_NET_NO_POSIX_NAMES
#include "cyw_net.h"
#include "cyw/bluetooth.h"
#include "program.h"

int cyw_bt_program_start(uint8_t address[6]) {
    int e = cyw_net_start();
    if (e)
        return e;
    cyw43_wifi_get_mac(&cyw43_state, CYW43_ITF_STA, address);
    address[5]++;  // as the vendor does it
    return cyw_bt_firmware(0);
}
