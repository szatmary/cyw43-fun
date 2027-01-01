// SPDX-License-Identifier: MIT
// A chip program with Bluetooth and nothing else
#include "cyw_chip.h"
#include "bt.h"

CYW_HCI_BUFFER(bt_hci);

static void wake(void) {}  // the timer only ends cyw_sleep()

void cyw_setup(void) {
    cyw_timer(BT_POLL_US, wake);
}

void cyw_loop(void) {
    bt_loop();
    uint32_t was = cyw_lock();  // an interrupt from here on ends the sleep at once
    if (bt_idle() && CYW_BOX->seq == CYW_BOX->done)
        cyw_sleep();
    cyw_unlock(was);
}
