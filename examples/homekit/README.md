# HomeKit light

The LED of the Pico W as a light in HomeKit, over Wi-Fi or Bluetooth LE. HomeKit, TCP/IP or the Bluetooth stack run in the Wi-Fi chip, see [modules/net/homekit](../../modules/net/homekit). For your own use: it is not certified by Apple, and the Home app says so. No real iPhone has been tried with it yet, only a test controller on a PC.

## Usage

Choose your own setup code in `main.c`, and build the examples with `-DCYW_BT_HOMEKIT=ON -DCYW_BT_BONDING=OFF` for Bluetooth, or `-DCYW_NET_HOMEKIT=ON` for Wi-Fi. For Wi-Fi enter the network name and password over USB:

```
n my network
w my password
```

They are kept only in RAM. The pairings are in the flash of the Pico and stay after a restart. `1` and `0` switch the light here, `forget` removes all pairings and restarts.


## Test results

On a Pico W, with the controller of `tests/` on a Mac in the same network, or with a second Pico W as its Bluetooth radio. **Not tested with an iPhone or the Home app.**

| | Wi-Fi | Bluetooth LE |
|---|---|---|
| Pairing, as the controller sees it | 2.6 s | 3.1 s |
| Pairing right after the start, when the chip has prepared nothing | 6.2 s | 5.0 s |
| New encrypted connection, median of 10 over Wi-Fi and 5 over Bluetooth | 0.19 s | 0.58 s, or 0.45 s when it resumes an earlier one |
| Changing a value, median of 20 | 7 to 17 ms | 119 ms |
| Longest stop of the chip's main loop | 13.3 ms | 11.0 ms |
| Use without a break: writes, reads, events, new connections | 5 times 240 s, 1187 writes, longest 195 ms | 200 s, 321 writes, longest 365 ms |

- The pairings were still there after restarts. In 8 tests each, the board restarted at a chosen step of saving the first pairing. Before the last page was written it came back unpaired, after it paired, and always worked. The flash kept its power in these tests.
- Over Wi-Fi, 8 connections at a time got every event; a ninth is refused.
- A wrong setup code is refused, and the right one works afterwards.
- Over Bluetooth, a phone that connects and says nothing is disconnected after 10 s. Finding all services takes 5.5 s, only the first time.
- Bluetooth next to TCP/IP (`-DCYW_BT_HOMEKIT=ON -DCYW_BT_BONDING=OFF -DCYW_NET_BLUETOOTH=ON`) works too: pairing 3.5 s, the other times as above. Wi-Fi was on but not connected to a network in these tests.
- This example takes 410 KB of flash with Wi-Fi, 225 KB of it the Wi-Fi firmware, 140 KB with Bluetooth alone, and 432 KB with Bluetooth next to TCP/IP. Of the Pico's RAM it uses 8, 6 and 8 KB, without the stacks and the heap.

`tests/homekit_native.py`, `tests/homekit_ble_native.py` and `tests/homekit_ble.py` test the protocol on a PC, also with random input.
