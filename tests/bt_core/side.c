// Next to the Wi-Fi firmware: memory that the program on the Bluetooth CPU may use, and the switch of the antenna
#include "cyw_chip.h"
#include "shared.h"

CYW_SHARED(ble_shared_t, shared);
CYW_SHARED(uint32_t, mailbox[272]);  // mailbox and log of the Bluetooth CPU
_Static_assert(sizeof mailbox == sizeof(cyw_box_t) + sizeof(cyw_log_t), "the size of both");

enum { LEAVE, TO_WIFI, TO_BLUETOOTH };
CYW_SHARED(uint32_t, want);      // LEAVE: as the firmware sets it
CYW_SHARED(uint32_t, looks);     // how often it was looked at,
CYW_SHARED(uint32_t, on_wifi);   // how often it was on Wi-Fi then,
CYW_SHARED(uint32_t, set_back);  // and how often the firmware had undone what we want

static void look(void) {
    bool wifi = REG16(MAC_ANT_A) & MAC_ANT_A_WIFI_M;
    looks++;
    on_wifi += wifi;
    if (want == LEAVE || wifi == (want == TO_WIFI))
        return;
    set_back++;
    wifi = want == TO_WIFI;
    REG16(MAC_ANT_A) = (REG16(MAC_ANT_A) & ~MAC_ANT_A_WIFI_M) | (wifi ? MAC_ANT_A_WIFI_M : 0);
    REG16(MAC_ANT_B) = (REG16(MAC_ANT_B) & ~MAC_ANT_B_WIFI_M) | (wifi ? MAC_ANT_B_WIFI_M : 0);
}

CYW_CALL(void, antenna, uint32_t to) {
    want = to;
    look();
    looks = on_wifi = set_back = 0;
}

void cyw_setup(void) {
    cyw_timer(1000, look);
}
