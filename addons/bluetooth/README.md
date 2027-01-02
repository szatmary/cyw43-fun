# Bluetooth in the Wi-Fi chip

The Bluetooth host stack ([BTstack](https://github.com/bluekitchen/btstack), from pico-sdk) runs on the Wi-Fi CPU. The Pico has file descriptors: a GATT server with pairing and bonding, and serial ports over classic Bluetooth. It only moves bytes and keeps the keys of bonded devices in its flash.

| | Wi-Fi and TCP/IP | classic Bluetooth | chip memory |
|---|---|---|---|
| option `CYW_NET_BLUETOOTH` of [the sockets](../../docs/api.md) | yes | no | 171 KB with TCP/IP, 4 sockets with rings of 4 KB |
| the same with our own Wi-Fi firmware, `-DCYW_NET_BARE=ON -DCYW_NET_TIGHT=ON` | yes | no | 196 KB of 505 KB with 8 sockets. [Who has the antenna](../../docs/own-firmware.md#bluetooth-next-to-wi-fi): Wi-Fi when it listens or sends, else Bluetooth |
| alone | no | with `-DCYW_BT_CLASSIC=ON` | 78 KB of 512 KB, more with classic |

`-DCYW_BT_BONDING=OFF` leaves pairing and bonding out, 23 KB less. `-DCYW_BT_HOMEKIT=ON` adds a [HomeKit accessory](../homekit).

```cmake
include(/path/to/cyw43-fun/cyw43_fun.cmake)     # after pico_sdk_init()
include(${CYW_ROOT}/addons/bluetooth/bluetooth.cmake)
target_link_libraries(my_project cyw_bt)
```

With TCP/IP, set `CYW_NET_BLUETOOTH` to `ON`, include `cmake/net.cmake` instead and link `cyw_net`.

```c
#include "cyw_bt.h"

static const cyw_gatt_t table[] = {  // heart rate, only for devices that paired with the passkey
    {"180d", "2a37", CYW_GATT_READ | CYW_GATT_NOTIFY | CYW_GATT_AUTHENTICATED, 8, 64},
};
int heart_rate;
const cyw_bt_config_t config = {.name = "pulse", .io = CYW_BT_DISPLAY, .need_passkey = true};
cyw_check(cyw_bt_start(&config));
int events = cyw_bt_events();
if (events < 0 || cyw_gatt_serve(table, 1, &heart_rate) || cyw_bt_advertise(true))
    panic("Bluetooth: errno %d", errno);
while (true) {
    struct pollfd p = {events, POLLIN};
    cyw_bt_event_t e;
    if (poll(&p, 1, 1000) > 0 && recv(events, &e, sizeof e, 0) > 0 && e.type == CYW_BT_SHOW)
        printf("passkey %06lu\n", e.passkey);
    uint8_t value[] = {0, 72};
    send(heart_rate, value, sizeof value, 0);   // to everybody who has subscribed
}
```

[cyw_bt.h](cyw_bt.h) describes all functions, [cyw_bt_types.h](cyw_bt_types.h) the sizes that can be changed.

## Pairing

- LE Secure Connections and, with classic, Secure Simple Pairing: compare numbers, show or type a passkey, or without one. `need_passkey` refuses everything that does not stop a man in the middle.
- The chip ends the connection after a failed pairing. After three in a row it refuses new ones for 60 s.
- The keys go to the program, which keeps them where it likes: `cyw_bt_bonds_t` in [cyw_bt.h](cyw_bt.h). With the [store in the flash](../../docs/api.md#what-stays-without-power) a power failure while writing leaves the older ones; they are not encrypted there. Without `bonds` in the configuration they are gone after a restart.
- Random numbers come from the Bluetooth controller (HCI LE Rand).

## Code in the chip

[chip/gatt.h](chip/gatt.h) is the same GATT server for a chip program, with answers that may come later. `tests/wifi_bt/gatt_chip.c` is an example.

## Limits

The start and a pairing stop everything else in the chip for up to 5.4 ms at a time next to the Wi-Fi firmware, 3.6 ms alone (measured). One LE connection, and one classic. Only the peripheral role: the chip does not scan or connect to other devices. TCP/IP and classic Bluetooth together do not fit next to the Wi-Fi firmware.

## Tests

`tests/bt_pairing.py` runs the chip program in an emulator against [Bumble](https://github.com/google/bumble). `tests/wifi_bt/pair.py` pairs two boards, the other one with BTstack on its Pico. `tests/bt_own.py` does it with our own Wi-Fi firmware on the first board, and measures both radios next to each other. `tests/bt_mac.py` is for a Mac and has not been run yet: no phone or computer was paired so far.
