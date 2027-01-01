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
| Use without a break: writes, reads, events, new connections | 75 minutes, 4451 writes, longest 749 ms, no connection lost | 200 s, 321 writes, longest 365 ms |

- The pairings were still there after restarts. In 8 tests each, the board restarted at a chosen step of saving the first pairing. Before the last page was written it came back unpaired, after it paired, and always worked. The flash kept its power in these tests.
- Over Wi-Fi, 8 connections at a time got every event; a ninth is refused.
- With 37 new WPA2 group keys in 3 minutes, from a second Pico W as the access point, nothing was lost: 173 writes, the longest 134 ms, and 20 of 20 questions by multicast answered (`tests/rekey.py`). New pairwise keys can interrupt the Wi-Fi connection, see [DESIGN.md](../../modules/net/DESIGN.md#new-wpa2-keys); HomeKit was not tested with them.
- A wrong setup code is refused, and the right one works afterwards.
- Over Bluetooth, a phone that connects and says nothing is disconnected after 10 s. Finding all services takes 5.5 s, only the first time.
- Bluetooth next to TCP/IP (`-DCYW_BT_HOMEKIT=ON -DCYW_BT_BONDING=OFF -DCYW_NET_BLUETOOTH=ON`) works too, also with TCP in both directions at the same time as fast as it goes:

| | joined, no traffic | with TCP traffic |
|---|---|---|
| Pairing | 3.6 s | 3.8 s |
| New encrypted connection, median of 5 | 0.59 s, or 0.41 s when it resumes an earlier one | 0.60 s, or 0.50 s |
| Changing a value during use, median and longest | 190 ms, 304 ms | 182 ms, 329 ms |
| Use without a break | 60 s, 92 changes | 300 s, 475 changes |
| TCP to the board and back, at the same time | | 111 and 131 KB/s during use, 107 and 116 KB/s with advertisements only |

  Later runs had 50 to 120 KB/s, depending on the air and the access point. Pauses of TCP of a second and more, seen in these tests, came from the timer of lwIP and not from Bluetooth; they are fixed, see [DESIGN.md](../../modules/net/DESIGN.md). About one or two in 70 Bluetooth connections fail to begin (reason 3e), with and without TCP; the next try worked.

- When saving fails or the application does nothing for 7 s, the phone gets an error, after 5 s at the latest, and the pairings are the same as before, also after a restart. Tested with pairing, adding and removing, over Wi-Fi and over Bluetooth.
- This example takes 410 KB of flash with Wi-Fi, 225 KB of it the Wi-Fi firmware, 140 KB with Bluetooth alone, and 432 KB with Bluetooth next to TCP/IP. Of the Pico's RAM it uses 8, 6 and 8 KB, without the stacks and the heap.

`tests/homekit_native.py`, `tests/homekit_ble_native.py` and `tests/homekit_ble.py` test the protocol on a PC, also with random input.
