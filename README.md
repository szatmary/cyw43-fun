# cyw43-fun

[![build](https://github.com/szatmary/cyw43-fun/actions/workflows/build.yml/badge.svg?branch=main)](https://github.com/szatmary/cyw43-fun/actions/workflows/build.yml)

**TCP, UDP and TLS inside the Wi-Fi chip of the Raspberry Pi Pico W and Pico 2 W.** The chip (CYW43439) has a CPU of its own with 512 KB of
RAM. The network stack runs there, and the Pico has file descriptors with the calls of POSIX:

```c
cyw_net_start();
cyw_net_join("my network", "my password", 30000);
int fd = socket(AF_INET, SOCK_STREAM, 0);
connect(fd, (struct sockaddr *)&server, sizeof server);
send(fd, "hello\n", 6, 0);
```

[docs/api.md](docs/api.md) has a first program, all options and more examples.

## What runs in the chip

There are two ways, with the same calls for your program:

| | Wi-Fi | TCP/IP | state |
|---|---|---|---|
| **with the vendor firmware** (default) | the firmware from your pico-sdk | lwIP, or our own with `CYW_NET_TIGHT` | the one to use today |
| **our own firmware**: `CYW_NET_BARE` and `CYW_NET_TIGHT` | ours, WPA2 and WPA3 | ours | an experiment, and where the work goes on |

With our own firmware we decide about each packet, from the air to the program: one pool of memory for all, no needless copies, little on the
air. **[docs/own-firmware.md](docs/own-firmware.md) is its design, with a table of what works.** It is not for products: only the vendor
firmware knows the radio rules of each country.

On top of the sockets, each an option of the build: HTTP client and server, MQTT, TLS 1.2, mDNS, an access point with DHCP, HomeKit, ESPHome,
ESP-NOW, and Bluetooth LE with pairing.

**Experimental and unofficial.** Not made or supported by Infineon or Raspberry Pi. Much of what is known here about the chip was measured or
found by reverse engineering, and the API may still change. Tested with pico-sdk 2.3.1.

## Getting started

You need [pico-sdk](https://github.com/raspberrypi/pico-sdk) with its submodules (tested with 2.3.1), `arm-none-eabi-gcc`, CMake 3.20, Ninja and Python 3. The [Raspberry Pi Pico extension](https://marketplace.visualstudio.com/items?itemName=raspberry-pi.raspberry-pi-pico) for VS Code installs all of them.

```
git clone https://github.com/szatmary/cyw43-fun
cd cyw43-fun
export PICO_SDK_PATH=/path/to/pico-sdk
cmake -S examples -B build -G Ninja -DPICO_BOARD=pico_w -DCYW_NET_HTTP=ON
cmake --build build --target web_server
```

Hold BOOTSEL while plugging the board in, then copy `build/web_server/web_server.uf2` to the drive that appears.

- On Windows without the extension, download prebuilt `picotool` and `pioasm` from [pico-sdk-tools](https://github.com/raspberrypi/pico-sdk-tools/releases) and set `picotool_DIR` and `pioasm_DIR` to the folders with `picotoolConfig.cmake` and `pioasmConfig.cmake`. Otherwise pico-sdk needs a Windows compiler to build them.
- On Windows, the paths of the project and pico-sdk must not contain accented characters.
- A warning about the missing mbedTLS submodule can be ignored for this project. lwIP is needed, unless you build with `CYW_NET_TIGHT`.

| Example | | needs |
|---|---|---|
| [`web_server`](examples/web_server) | web server and client | `-DCYW_NET_HTTP=ON` |
| [`tls`](examples/tls) | gets web pages over HTTPS | `-DCYW_NET_TLS=ON -DCYW_NET_HTTP=ON`, BearSSL and micro-ecc |
| [`wifi_setup`](examples/wifi_setup) | a new device opens its own network with a page to enter the home network | `-DCYW_NET_HTTP=ON -DCYW_NET_AP=ON` |
| [`esphome`](examples/esphome) | the board in Home Assistant, like an ESPHome device | `-DCYW_NET_ESPHOME=ON` |
| [`homekit`](examples/homekit) | the LED as a light in HomeKit, over Wi-Fi or Bluetooth LE. Not certified by Apple | `-DCYW_NET_HOMEKIT=ON` or `-DCYW_BT_HOMEKIT=ON` |
| [`espnow`](examples/espnow) | ESP-NOW with the vendor firmware, also while connected to a network | nothing of this library |

`web_server` and `tls` also build with our own firmware (`-DCYW_NET_BARE=ON`, and `-DCYW_NET_TIGHT=ON` for our TCP/IP). `wifi_setup` needs the
vendor firmware, as it looks for networks while it has one of its own, and is left out. `espnow` is a program for the vendor firmware in any case; with our own firmware ESP-NOW is the option `-DCYW_NET_ESPNOW=ON` of the sockets.

## Where things are

| | |
|---|---|
| **`firmware/`** | **runs in the chip** |
| `firmware/base` | start, log, ROM functions, timers |
| `firmware/radio` | radio, sending and receiving frames, DMA, AES of the MAC |
| `firmware/wifi` | joining a network, keys, encryption |
| `firmware/ip` | our own TCP, UDP, DHCP, DNS, and the pool |
| `firmware/tls`, `firmware/crypto` | TLS and cryptography |
| `firmware/sockets` | what the Pico sees: the main program with our own TCP/IP |
| `firmware/lwip` | the same with lwIP, until ours can do everything |
| `firmware/vendor` | the connection to the vendor firmware |
| **`pico/`** | **runs on the Pico** |
| `pico/bus` | the bus to the chip, loading programs |
| `pico/sockets`, `pico/tls` | the calls of POSIX |
| `pico/random` | random numbers for keys |
| `pico/store` | what stays without power: records in the flash of the Pico |
| `pico/http`, `pico/mqtt` | HTTP and MQTT on top of the sockets |
| **`addons/`** | access point, mDNS, HomeKit, ESPHome, ESP-NOW, Bluetooth. What is in a folder `chip/` there runs only in the chip |
| `include/cyw` | headers for both sides |
| `cmake/net.cmake`, `cyw43_fun.cmake` | the library for your `CMakeLists.txt`: the network stack, and programs of your own |
| `examples/`, `tests/`, `template/` | programs, tests, and the start of a new project |
| `tools/`, `python/` | build tools, and `tools/monitor` to look into the chip from a PC |
| `regs/` | tables of the registers; `tools/gen_regs.py` makes headers and a document of them |

| To read | |
|---|---|
| [api.md](docs/api.md) | how to use the network stack, options, memory |
| [own-firmware.md](docs/own-firmware.md) | design and state of our own firmware |
| [tls13.md](docs/tls13.md) | TLS 1.3 with a handshake of our own: study and prototype on a PC |
| [tcpip.md](docs/tcpip.md) | our own TCP/IP and its pool in detail |
| [protocols.md](docs/protocols.md) | how the stack with lwIP, TLS and the protocols works inside, and what was measured |
| [net-without-firmware.md](docs/net-without-firmware.md) | the study that our own firmware began with |
| [vendor-firmware.md](docs/vendor-firmware.md) | how the vendor firmware works, Wi-Fi and Bluetooth, and what we can learn from it |
| [chip-programs.md](docs/chip-programs.md) | programs of your own for the chip, direct use of the radio, Python |
| [registers.md](docs/registers.md), [psm.md](docs/psm.md) | the hardware |
| [80211n.md](docs/80211n.md) | how the chip sends and receives 802.11n, and what it is worth |
| [compression.md](docs/compression.md) | packing the firmware |
| [tests.md](docs/tests.md) | all tests |

## Where it comes from

This is a fork of [MakerClassCZ/cyw43-fun](https://github.com/MakerClassCZ/cyw43-fun), an SDK for programs in the CYW43439. Loading programs, the
bus, the radio functions, the register tables and the first WPA2 client without vendor firmware come from there. **Its examples are not here any
more:** for Thread, Zigbee, Matter, SDR, nRF24, micro:bit, ExpressLRS and others go to the original.

To cite the original: the DOI [10.5281/zenodo.25691660](https://doi.org/10.5281/zenodo.25691660) covers all versions; each release also has a separate DOI on Zenodo. The citation data is in [CITATION.cff](CITATION.cff).

## Licence

MIT, see [LICENSE](LICENSE). Three files on the Pico side are based on pico-sdk code and also keep its licence, see [LICENSE-pico-sdk.txt](LICENSE-pico-sdk.txt). Monocypher in `firmware/crypto` has the 2-clause BSD licence or CC0, see [LICENSE-monocypher.md](firmware/crypto/LICENSE-monocypher.md).

This repository contains no vendor firmware. The build takes it from your pico-sdk and includes it in the UF2 file; next to our programs it is also modified. Check the firmware licence before distributing such a UF2 file.

The name is a nod to [ch32fun](https://github.com/cnlohr/ch32fun).
