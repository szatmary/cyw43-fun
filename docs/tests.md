# Tests

`tools/ci.sh pico_w` runs all tests that need no board and builds every variant. The programs for the boards are built together with the
examples, with `-DCYW_GUARD=1`. Each Python file says at its top how to start it.

## On a PC

| | |
|---|---|
| `tests/offline.py` | generator, Python API and host tests with a simulated bus, using GCC and arm-none-eabi-gcc |
| `tests/random_native.py` | the random numbers of `pico/random`, with oscillators that work and that do not. Needs a C compiler with sanitizers |
| `tests/http_native.py` | HTTP of `pico/http` on a PC, with its sockets and with random input. Needs a C compiler with sanitizers |
| `tests/mqtt_native.py` | MQTT client of `pico/mqtt` against a broker on the PC, and with random input. Also against Mosquitto if it is in `PATH` |
| `tests/ap_native.py` | DHCP and DNS server of the access point of `addons/ap` with clients of its own, and with random input. Needs a C compiler with sanitizers |
| `tests/mdns_native.py` | multicast DNS of `addons/mdns` with lwIP on a PC. Needs `PICO_SDK_PATH` |
| `tests/tcpip_native.py` | our own TCP/IP ([tcpip.md](tcpip.md)) on a PC: against itself and lwIP through a simulated network, and with random input. Needs `PICO_SDK_PATH` |
| `tests/esphome_native.py` | ESPHome native API of `addons/esphome` against aioesphomeapi on the PC, and with random input |
| `tests/homekit_native.py` | HomeKit of `addons/homekit` on a PC, with a controller of its own, and with random input. Needs the Python package `cryptography` |
| `tests/homekit_ble_native.py` | the same over Bluetooth LE |
| `tests/homekit_ble.py` | HomeKit over Bluetooth LE: the chip program in the emulator, against Bumble. Needs `unicorn`, `bumble` and `cryptography` |
| `tests/emulate.py` | optional chip tests with Unicorn 2 after building examples with `-DCYW_GUARD=1` |
| `tests/tls_native.py` | on the PC: the TLS records, cut everywhere, forged and in the wrong order. Needs `BEARSSL_PATH` and the Python package cryptography |
| `tests/tls_client_native.py` | on the PC: how the chip checks a server, in handshakes with OpenSSL: good, bad and damaged certificates, the program that decides, attacks on it, old sessions. Needs `openssl`, `BEARSSL_PATH` and `MICRO_ECC_PATH` |
| `tests/hs_native.py` | on the PC: the handshake of TLS 1.3 ([tls13.md](tls13.md)) against RFC 8448, OpenSSL and a server that breaks rules. Needs `openssl`, `BEARSSL_PATH`, `MICRO_ECC_PATH` and the Python package cryptography |
| `tests/wycheproof.py` | on the PC: X25519, P-256, ECDSA and RSA of the chip against the vectors of [Wycheproof](https://github.com/C2SP/wycheproof), a copy of which is at `WYCHEPROOF_PATH`. Needs `BEARSSL_PATH` and `MICRO_ECC_PATH` too |
| `tests/hs_fuzz.py` | on the PC: random messages for the handshake of TLS 1.3, led by the coverage (libFuzzer). `FUZZ_CLANG` is a clang that has it, which that of Apple is not. Needs what `hs_native.py` needs |
| `tests/hs_chip.py` | size of that handshake on the chip, and its instructions in an emulator. Needs `unicorn` too |
| `tests/bt_pairing.py` | chip program of `addons/bluetooth` in an emulator, pairing with Bumble |
| `tests/join_native.py` | joining a network with our own Wi-Fi client on a PC: frames that are short, in pieces, repeated, not encrypted or out of order, and random ones. Needs a C compiler with sanitizers |
| `tests/ccmp_native.py`, `tests/wpa_native.py` | encryption and keys of our own Wi-Fi client on a PC. Need the Python package `cryptography` |

## With a board

| | |
|---|---|
| `tests/mqtt.py` | MQTT of `pico/mqtt` with Mosquitto on the PC and `tests/net` on the board, `--tls` with TLS. Needs the programs of Mosquitto in `PATH`; without them it fails |
| `tests/homekit_ble_board.py` | HomeKit over Bluetooth LE on a board, with a second one as the radio of the controller |
| `tests/homekit_board.py` | HomeKit on a board, with `tests/homekit/board.c` on it and the PC as the controller |
| `tests/board.py` | board test through the monitor, about a minute |
| `tests/air.py` | radio test with two boards running the monitor |
| `tests/psm.py` | tests of the assembler and, with a board running the monitor, the PSM |
| `tests/ht.py` | 802.11n frames between two boards running the monitor, on the channel of our own access point |
| `tests/rx.c` | receiving long Wi-Fi frames by DMA |
| `tests/firmware.py` | starts of the Wi-Fi firmware and of two large programs, which the chip or the Pico unpacks: packed, damaged and with too little heap; with `tests/firmware` on the board |
| `tests/beside.py` | test of the `WIFI` mode, with `tests/beside` on the board |
| `tests/tls.py` | TLS for the sockets, with `tests/tls` on the board; the PC makes certificates, good and bad ones, and is the server |
| `tests/net.py` | sockets, with `tests/net` on the board and the PC as the peer; `--native` checks the tests with the sockets of a Mac |
| `tests/ap.py` | access point of `addons/ap` between two boards with `tests/net` |
| `tests/rekey.py` | new WPA2 keys while connections are open, between two boards with `tests/net`, built with `-DCYW_NET_AP=ON -DCYW_NET_REKEY=ON` |
| `tests/api`, `tests/host_log` | host–chip communication tests; `host_log` prints the result on USB |
| `tests/bt_bus` | passive BLE reception interleaved with RAM transfers. Build with `-DCYW_GUARD=1` and open USB serial to run |
| `tests/bt_ram.py` | how much RAM the vendor Bluetooth firmware leaves free, with a board running the monitor. Does not work with this firmware: it refuses the command to read its RAM (status 0x12) for every address and length |
| `tests/wifi_bt` | `addons/bluetooth` on a board; `pair.py` pairs it with a second one that runs `peer` |
| `tests/bt_mac.py` | pairs a Mac with `tests/wifi_bt`. Not run yet |
| `tests/bt.py` | connects from a Windows PC to `tests/bt_echo` |

`tests/net.py` and `tests/tls.py` answer names themselves on port 53 of the PC. Only one of them can have it, the other waits.
