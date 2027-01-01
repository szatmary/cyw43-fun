# HomeKit in the Wi-Fi chip

A HomeKit accessory whose whole protocol runs in the CYW43439, over Wi-Fi or over Bluetooth LE: pairing, encryption, HTTP, TCP/IP and the announcement in the network, or GATT and the advertisement. The Pico describes the accessory in a table, hears what a phone has changed, and keeps the pairings in its flash.

**This is for devices you make yourself. It is not certified by Apple** and has no proof of a certification (MFi): the Home app says that the accessory is not certified and asks before it adds it. Don't sell devices with it; for products Apple has the MFi Program.

```c
#include "cyw_homekit.h"

enum { LAMP };  // your own numbers
static const homekit_item_t items[] = {HOMEKIT_LIGHTBULB("Lamp"), HOMEKIT_ON(LAMP)};
static const homekit_accessory_t accessory = {
    .name = "Lamp", .category = HOMEKIT_CATEGORY_LIGHTBULB,
    .code = "518-32-746",  // choose your own
    .items = items, .count = count_of(items)};

int home = homekit_open(&accessory, &homekit_flash);  // after cyw_net_join() or cyw_bt_start()
for (homekit_event_t e; !homekit_read(home, &e);)
    if (e.type == HOMEKIT_WRITTEN && e.id == LAMP)
        gpio_put(PIN, e.value);
```

| option | transport | chip program | Wi-Fi firmware |
|---|---|---|---|
| `CYW_NET_HOMEKIT` | Wi-Fi, TCP/IP, 8 phones at a time. With `modules/net/net.cmake`, library `cyw_net` | 183 KB, 54 KB stay free next to the firmware | needed |
| `CYW_BT_HOMEKIT`, `CYW_BT_BONDING=OFF` | Bluetooth LE, one phone at a time. With `modules/bluetooth/bluetooth.cmake`, library `cyw_bt` | 104 KB of 512 KB | not in the flash at all |
| the same and `CYW_NET_BLUETOOTH` | Bluetooth LE next to sockets. With `modules/net/net.cmake`, library `cyw_net` | 166 KB with 3 sockets and rings of 2 KB, of about 174 KB that fit | needed |

HomeKit over Bluetooth has its own pairing and encryption. `CYW_BT_BONDING=OFF` leaves out the one of Bluetooth, which saves 23 KB in the chip; keep it if the same program has other characteristics that need it. Wi-Fi and Bluetooth HomeKit in one program are not possible.

[cyw_homekit.h](cyw_homekit.h) has the functions, [homekit_items.h](homekit_items.h) the services and characteristics, [examples/homekit](../../../examples/homekit) a complete program.

## Good to know

- Call `homekit_read()` all the time, or when `cyw_poll()` says so. It also saves changed pairings, and the phone waits for that.
- A pairing is only added or removed once it is saved. If saving fails or takes longer than 5 s, the phone gets an error and the pairings stay as they were. The chip asks to save again after 10 s. Over Bluetooth, changes are announced with a number that has to be in the flash first, once in 64 changes: if that cannot be saved either, disconnected phones hear of no further changes.
- Saving switches the interrupts of the Pico off for the time of a flash erase, typically 50 ms. If a program runs on the second core, it must call `flash_safe_execute_core_init()` first; otherwise saving fails with `EPERM`.
- The pairings are in two sectors of the flash in turn, 20 KB before its end, see [homekit_flash.h](homekit_flash.h). A power cut while saving leaves the old or the new ones. The Wi-Fi and the Bluetooth program use the same record, so the accessory keeps its identity and its pairings when it changes from one to the other. `homekit_storage_t` puts them somewhere else.
- The flash is not encrypted: who can read it has the keys of the accessory.
- After 100 wrong setup codes the accessory refuses to pair, as HomeKit demands. `homekit_forget()` resets that.
- `CYW_NET_HOMEKIT` sets what fits into the chip next to its firmware: 9 sockets, which HomeKit uses all, with rings of 2 KB. An application with sockets of its own sets `CYW_NET_SOCKETS` higher.

## Limitations

- One accessory, no bridge. At most 8 services and 32 characteristics, two and seven of them HomeKit's own (over Bluetooth one and six more of both); `HK_SERVICES` and `HK_CHARACTERISTICS` change that.
- Only numbers and booleans can change; texts are fixed. No characteristics of your own, no cameras.
- Wi-Fi name and password come from the application; HomeKit's way to set them from the phone is missing.
- Over Bluetooth: once opened the accessory stays open until the next restart. Pairing steps have to ask for their reply in the same request.
