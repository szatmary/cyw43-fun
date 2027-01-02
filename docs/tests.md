# Tests

`tools/ci.sh pico_w` runs all tests that need no board and builds every variant. For the whole check it needs:

| | for |
|---|---|
| `PICO_SDK_PATH`, `arm-none-eabi-gcc`, CMake, Ninja, a C compiler with sanitizers | all of it |
| `BEARSSL_PATH` | TLS: its tests and builds (`tls`) |
| `MICRO_ECC_PATH` | TLS as well, and WPA3, which is in every build with `CYW_NET_BARE` and in every virtual board |
| `WYCHEPROOF_PATH`, a copy of [Wycheproof](https://github.com/C2SP/wycheproof) | `tests/wycheproof.py` (`wycheproof`) |
| `FUZZ_CLANG`, a clang with libFuzzer, which that of Apple is not | `tests/hs_fuzz.py` (`fuzz`) |
| Python package `cryptography` | HomeKit, TLS, CCMP, WPA and the virtual boards |
| Python package `pyserial` | `tests/net.py` with a virtual board, on a Mac |
| Python package `aioesphomeapi` | 30 cases of `tests/esphome_native.py` |
| Python packages `unicorn` and `bumble` | `tests/emulate.py` and `tests/hs_chip.py` (`unicorn` alone), `tests/bt_pairing.py`, `tests/homekit_ble.py` |
| Mosquitto in `PATH` | the cases of `tests/mqtt_native.py` against it (`mosquitto`) |

    python3 -m venv venv && venv/bin/pip install cryptography pyserial aioesphomeapi unicorn bumble
    PATH=$PWD/venv/bin:$PATH tools/ci.sh pico_w

If one of them is missing, it stops with an error before the first test, and so it does when a test skips cases by itself. Who wants to do
without some says so: `tools/ci.sh pico_w --without aioesphomeapi unicorn bumble mosquitto tls`, with the names that are in code style above.
The last lines list the tests that were left out, so that a test that did not run cannot look like one that passed. The virtual board needs
a Mac; elsewhere it is left out and listed too. The programs for the boards are built together with the
examples, with `-DCYW_GUARD=1`: that adds `tests/guard.c`, which restarts a board after a crash or a hang, and the programs of `tests/`
to the build of `examples/`. Each Python file says at its top how to start it.

## On a PC

| | |
|---|---|
| `tests/offline.py` | generator, Python API and host tests with a simulated bus, the division of `firmware/base/div64.c`, and the store of `pico/store` on memory that behaves like flash, with a power cut at every byte of a write. Uses GCC, arm-none-eabi-gcc and a C compiler with sanitizers |
| `tests/random_native.py` | the random numbers of `pico/random`, with oscillators that work and that do not. Needs a C compiler with sanitizers |
| `tests/http_native.py` | HTTP of `pico/http` on a PC, with its sockets and with random input. Needs a C compiler with sanitizers |
| `tests/packed.py BUILD_FOLDER...` | every image that a build packed with `CYW_FIRMWARE_COMPRESSED`, unpacked on a PC by the code of the chip and of the Pico, whole, damaged and cut off. Needs a C compiler with sanitizers |
| `tests/mqtt_native.py` | MQTT client of `pico/mqtt` against a broker on the PC, and with random input. Also against Mosquitto if it is in `PATH` |
| `tests/ap_native.py` | DHCP and DNS server of the access point of `addons/ap` with clients of its own, and with random input. Needs a C compiler with sanitizers |
| `tests/mdns_native.py` | multicast DNS of `addons/mdns` on a PC, with our own TCP/IP under it |
| `tests/tcpip_native.py` | our own TCP/IP ([tcpip.md](tcpip.md)) on a PC: against itself and lwIP through a simulated network, and with random input. Needs `PICO_SDK_PATH` |
| `tests/esphome_native.py` | ESPHome native API of `addons/esphome` against aioesphomeapi on the PC, and with random input |
| `tests/homekit_native.py` | HomeKit of `addons/homekit` on a PC, with a controller of its own, and with random input. Needs the Python package `cryptography` |
| `tests/homekit_ble_native.py` | the same over Bluetooth LE |
| `tests/homekit_ble.py` | HomeKit over Bluetooth LE: the chip program in the emulator, against Bumble. Needs `unicorn`, `bumble` and `cryptography` |
| `tests/emulate.py` | clock and radio of built chip programs in an emulator, after building examples with `-DCYW_GUARD=1`. Needs `unicorn` |
| `tests/tls_native.py` | on the PC: the TLS records, cut everywhere, forged and in the wrong order. Needs `BEARSSL_PATH` and the Python package cryptography |
| `tests/tls_client_native.py` | on the PC: how the chip checks a server, in handshakes with OpenSSL: good, bad and damaged certificates, the program that decides, attacks on it, old sessions. Needs `openssl`, `BEARSSL_PATH` and `MICRO_ECC_PATH` |
| `tests/hs_native.py` | on the PC: the handshake of TLS 1.3 ([tls13.md](tls13.md)) against RFC 8448, OpenSSL and a server that breaks rules. Needs `openssl`, `BEARSSL_PATH`, `MICRO_ECC_PATH` and the Python package cryptography |
| `tests/wycheproof.py` | on the PC: X25519, P-256, ECDSA and RSA of the chip against the vectors of [Wycheproof](https://github.com/C2SP/wycheproof), a copy of which is at `WYCHEPROOF_PATH`. Needs `BEARSSL_PATH` and `MICRO_ECC_PATH` too |
| `tests/hs_fuzz.py` | on the PC: random messages for the handshake of TLS 1.3, led by the coverage (libFuzzer). `FUZZ_CLANG` is a clang that has it, which that of Apple is not. Needs what `hs_native.py` needs |
| `tests/hs_chip.py` | size of that handshake on the chip, and its instructions in an emulator: it must end without an alert and within its stack. Needs `unicorn` too |
| `tests/bt_pairing.py` | chip program of `addons/bluetooth` in an emulator, pairing with Bumble. Needs `unicorn` and `bumble` |
| `tests/doze_native.py` | when our own Wi-Fi client switches its receiver off between beacons, on a PC: late and missing beacons, a wrong clock, waiting packets, broadcasts. Needs a C compiler with sanitizers |
| `tests/queue_native.py` | which frame our own access point sends next, on a PC: stations that sleep, ask for a frame, wake up or go, and frames to everybody after a beacon. Needs a C compiler with sanitizers |
| `tests/join_native.py` | joining a network with our own Wi-Fi client on a PC: frames that are short, in pieces, repeated, not encrypted or out of order, and random ones. Then an access point that repeats, throws out, starts again, gives new keys and stops its beacons, while frames get lost: both sides must find back to each other, and no number of a frame may be used twice with one key. Needs a C compiler with sanitizers |
| `tests/ccmp_native.py`, `tests/wpa_native.py` | encryption and keys of our own Wi-Fi client on a PC, with WPA2 and WPA3: messages that were changed or repeated, AES-CMAC of RFC 4493, proofs of protected frames. Need the Python package `cryptography` |
| `tests/sae_native.py` | the handshake of WPA3 (`firmware/wifi/sae.c`) on a PC: the examples of IEEE 802.11 (annex J.10) and RFC 9380, a second implementation in Python (`tests/virtual/sae.py`), wrong passwords, tokens, our own commit sent back, points and numbers that are not allowed, and that each password takes as many multiplications. Needs a C compiler and `MICRO_ECC_PATH` |
| `tests/virtual_native.py` | the access point and the network for [virtual boards](#virtual-boards), with our own Wi-Fi client and TCP/IP as the station. Its class `Wpa3`: both ways to the point, tokens, a wrong password, our commit sent back, lost frames, forged and real goodbyes, new keys, an access point or a board that starts again, no step down to WPA2. Needs `PICO_SDK_PATH`, `MICRO_ECC_PATH` and the Python package `cryptography` |

## With a board

| | |
|---|---|
| `tests/mqtt.py` | MQTT of `pico/mqtt` with Mosquitto on the PC and `tests/net` on the board, `--tls` with TLS. Needs the programs of Mosquitto in `PATH`; without them it fails |
| `tests/homekit_ble_board.py` | HomeKit over Bluetooth LE on a board, with a second one as the radio of the controller |
| `tests/homekit_board.py` | HomeKit on a board, with `tests/homekit/board.c` on it and the PC as the controller. At its end, also after a failure, the store in the flash is erased |
| `tests/store_board.py` | the store in the flash on a board, with `tests/store/board.c` on it: the Wi-Fi record is kept, the board restarts and joins with it, forgets it and restarts again. The only test that puts the name and the password of the network into the flash of a board: it forgets the record first and last, also when it fails or is stopped, and then the board searches its whole flash for the password and the store for the name. It prints neither |
| `tests/board.py` | board test through the monitor, about a minute |
| `tests/air.py` | radio test with two boards running the monitor |
| `tests/psm.py` | tests of the assembler and, with a board running the monitor, the PSM |
| `tests/rates.py` | frames at each rate from 1 to 54 Mb/s, good, with a wrong key and with a wrong checksum, from one board with the monitor to the receiver of our own firmware (`wmac.c`) on a second one |
| `tests/ht.py` | frames of 802.11g and 802.11n between two boards running the monitor, on the channel of our own access point, with the power of the product, or less with `DBM=8`. Its last table, good frames of 50 for each rate and power, shows if the transmitter is clean |
| `tests/rx.c` | receiving long Wi-Fi frames by DMA |
| `tests/firmware.py` | starts of the Wi-Fi firmware and of two large programs, which the chip or the Pico unpacks: packed, damaged and with too little heap; with `tests/firmware` on the board |
| `tests/beside.py` | test of the `WIFI` mode, with `tests/beside` on the board |
| `tests/tls.py` | TLS for the sockets, with `tests/tls` on the board; the PC makes certificates, good and bad ones, and is the server. Its case `four`, only when named and with `CYW_NET_TIGHT`: four connections that begin together, each with a server of its own so that all four have a full handshake, 300 KB each way at once, 300 KB in records of 16 KB to all four at once, and, if the pool keeps memory for four records, one connection that the program reads last |
| `tests/stream.py` | TCP next to Bluetooth LE in all its states, bytes both ways as fast as they go, with `tests/stream` on the board and for Bluetooth a second one with `tests/homekit/radio` |
| `tests/net.py` | sockets, with `tests/net` on the board and the PC as the peer; `--native` checks the tests with the sockets of a Mac. `http_crowd` allows no lost request. `icmp` (programs with `CYW_NET_TIGHT`) pings the router, the PC and an address that nobody has. `clock` (programs with `CYW_NET_TIGHT`) compares the time of day with the PC's and names other time servers: real ones on a board, and on a virtual board one of its network that is 1000 s ahead. `second_computer` needs another board with `tests/net`: `--second PORT` |
| `tests/mdns.py` | multicast DNS with `tests/net` on the board, built with `-DCYW_NET_MDNS=ON`, and the PC as the other device in the group 224.0.0.251: announcements, questions, a plain resolver, new texts, goodbye, a name that is taken. With our own firmware it ends with how long the receiver was off, without questions and with one each second; a board without the option does only that, for the comparison. Runs with a virtual board too, after `tests/virtual/build.py -DCYW_NET_MDNS=1` |
| `tests/espnow.py` | ESP-NOW of `addons/espnow` between two boards with `tests/net`, built with `-DCYW_NET_ESPNOW=ON` and our own firmware: with no network, with one or both in the network of `~/.cyw43-test-wifi`, and with `-DCYW_NET_AP=ON` as an access point with a stranger and with its own station. Runs with two virtual boards too, after `tests/virtual/build.py -DCYW_NET_ESPNOW=1 -DCYW_NET_AP=1` |
| `tests/ap.py` | access point of `addons/ap` between two boards with `tests/net`, built with `-DCYW_NET_AP=ON -DCYW_NET_HTTP=ON`: addresses, transfers, broadcasts, a wrong password, a station that sleeps, leaves or vanishes, 64 digits as the key. Each of the two may have our own firmware; what that one cannot do is left out. `--third PORT` for two stations that talk to each other |
| `tests/rekey.py` | new WPA2 keys while connections are open, between two boards with `tests/net`, built with `-DCYW_NET_AP=ON -DCYW_NET_REKEY=ON`. The second may have our own firmware instead |
| `tests/api`, `tests/host_log` | host–chip communication tests; `host_log` prints the result on USB |
| `tests/bt_bus` | passive BLE reception interleaved with RAM transfers. Build with `-DCYW_GUARD=1` and open USB serial to run |
| `tests/bt_ram.py` | how much RAM the vendor Bluetooth firmware leaves free, with a board running the monitor. Does not work with this firmware: it refuses the command to read its RAM (status 0x12) for every address and length |
| `tests/bt_own.py` | Bluetooth LE next to our own Wi-Fi firmware, with `tests/net` built with `-DCYW_NET_BARE=ON -DCYW_NET_TIGHT=ON -DCYW_NET_BLUETOOTH=ON` on one board (its commands `bt ...` are in `tests/net/bt_ops.c`), `tests/wifi_bt/peer` as the central on a second one, and the PC for TCP. Parts: `alone` (no network wanted: advertise, connect, pair with a passkey, values), `antenna` (how strong the peer hears the board with the antenna on Wi-Fi and on Bluetooth), `idle` (joined: beacons heard and receiver off, without Bluetooth, advertising, connected), `transfer` (1 MB each way in turns without Bluetooth and with a connection that is read all the time). It prints the numbers; it fails when a connection is lost, a value is not read or fewer than 9 of 10 beacons come |
| `tests/wifi_bt` | `addons/bluetooth` on a board; `pair.py` pairs it with a second one that runs `peer`. `-DALONE=ON` builds it without Wi-Fi and TCP/IP, and then `-DCYW_BT_CLASSIC=ON` adds classic Bluetooth |
| `tests/bt_mac.py` | pairs a Mac with `tests/wifi_bt`. Not run yet |
| `tests/bt.py` | connects from a Windows PC to `tests/bt_echo` |

A command of `tests/net` or `tests/tls` over its time limit ends in a restart of the board. Before that, 12 and 4 s ahead of the limit, it shows
what the radio, each connection and the memory of the chip are doing (`tests/limit.c`). `tell` shows the same at any time.

`tests/net.py` and `tests/tls.py` answer names themselves on port 53 of the PC. Only one of them can have it, the other waits.

## Virtual boards

A virtual board is a program of this PC with the code of the chip and of the Pico. `tests/virtual/air.py` gives it an access point and a
network, and runs the tests for a board with it. They need no change. For example:

    python tests/virtual/build.py
    python tests/virtual/air.py --trouble lost_to=10 --trouble drop=1 -- tests/net.py PORT tcp_client udp_address

`tests/virtual/full_queue.py` is a test of its own, run the same way: many pings while all places for frames to send are taken. Their
answers must wait for one, and what does not go out must be counted. `tests/virtual/stranger.py` is another: frames that only look as if they
came from the access point. `tests/virtual/new_keys.py` is the third: new pairwise keys while data goes
both ways, also if frames or the last message about the keys get lost, or the access point goes on with its old numbers.

`air.py --security wpa3` or `both` gives the access points WPA3, `--hunting` without hash-to-element, as older ones are, and `--token` with a token for each join:

    python tests/virtual/air.py --security wpa3 -- tests/net.py PORT tcp_client

`air.py --point CHANNEL:DBM` adds an access point with the same name, password and network on another channel, as often as it is given, and says
how strong the boards hear it. `tests/virtual/roam.py` is the test for a board between two of them: what it does when the one in use
goes away, and how long no answer comes then.

A board can also be the access point for others. `air.py` passes frames between boards on the same channel, and the one that gets
it gives the answer. Two that send to each other at the same moment do not hear each other, as on air:

    python tests/virtual/build.py -DCYW_NET_AP=1 -DCYW_NET_HTTP=1
    python tests/virtual/air.py --boards 3 -- tests/ap.py PORT PORT2 --third PORT3

Without a command the boards run until Ctrl-C, and `tests/virtual/control.py` gives commands: trouble, new keys, the access point goes
away and comes back. `air.py --help` and `control.py` list everything. `--capture FILE` keeps
the packets of the network for `tcpdump -r` and Wireshark. On a Mac `tools/ci.sh` runs some cases
of `tests/net.py` and `tests/ap.py`, `tests/virtual/full_queue.py`, `stranger.py` and `new_keys.py` this way.

Many runs can go on at the same moment. The port of a board is a `/dev/ttys...` of the system, and when it closes the next board of any run may
get the same name. So a run ends when one of its boards ends, and the board and the command end with their `air.py`, even if that is killed. Our
tests open a port only for themselves: a second one gets "Could not exclusively lock port". `tests/virtual/at_once.py` tests this.

A run that fails shows at its end what its boards said, and a run fails if a board ends by itself, even if the command does not notice it.
`tests/virtual/last_words.py` tests this. A run that passes shows nothing of it, `air.py --verbose` shows it at once.

- **The access point** (`access_point.py`, `cipher.py`): WPA2, and with `--mixed` WPA/WPA2 with TKIP for the frames to everybody. Written from
  the standard, not from our code.
- **The network** (`network.py`): 192.0.2.0/24 with a router (.1: DHCP, DNS, time), the PC (.2) and the boards (from .10). Nothing leaves the PC:
  there is no way from there to real devices, and names of the internet are unknown.
- **The sockets** (`sockets.py`, `gateway.c`): TCP of the board ends at lwIP, and goes on through a socket of 127.0.0.1. The PC's Python programs
  get sockets that know 192.0.2.0/24, so the board sees the right addresses and ports, and so do they. Other programs (`curl`) get a SOCKS proxy.
  Each test has a home folder of its own, with a made-up name and password, so the real ones cannot be used.
- **Trouble** (`radio.py`): on the air (lost, not acknowledged, forged, `ahead`: forged with a number far ahead, out of order, `slow`: at 6 Mb/s, no beacons), in the receiver of a board (cut off, a wrong bit, not brought by the
  DMA, or shifted, `headless`: its PLCP header is never announced, `shrinks`: the MAC counts fewer bytes at the end than before), and behind the access point (lost, double, swapped, late). The same
  `--seed` makes the same decisions. `tests/net.py --udp-trouble PERCENT` says how many datagrams are lost or doubled on purpose, for the
  cases `latency`, `udp_echo`, `udp_ring` and `udp_sizes`; the other cases with datagrams need each one.
- **`tests/tls.py --loss PERCENT`** says the same for its case `data`, which then sends 1 MB / (1 + PERCENT): a command has 60 s, and with losses TCP
  waits most of the time. Everything must arrive, only the speed is open. With `--trouble drop=PERCENT`, 10 runs each, KB/s: lowest, median, highest

  | | the PC sends | the board sends | echo |
  |---|---|---|---|
  | 5 % | 33, 131, 293 | 198, 444, 1267 | 22, 62, 882 |
  | 10 % | 6, 36, 768 | 10, 149, 1068 | 9, 24, 67 |

  The PC is slower because its TCP (lwIP) has no more than 6 packets on their way, and waits 0.6 s or longer if that does not show a loss.

### What stops the traffic

`python tests/virtual/air.py -- tests/virtual/stalls.py PORT [case ...]` makes one trouble after the other while a board returns small messages,
and shows the longest gap and what the board's command `radio` has counted. To find out which of them a stall on a real board was:

| trouble | UDP | TCP | the line `radio` |
|---|---|---|---|
| repeated frames come after the next one (`behind`) | each is lost for good, no gap | 0.6 s | `old` grows by one for each, and nothing else |
| the access point does not hear our acknowledgements | nothing lost, no gap | no gap | `again` |
| we do not hear its acknowledgements | nothing lost, no gap | no gap | `lost`, and `sent` far above `answered` |
| we hear nothing for 1 or 3 s | that time | 1.6 or 4.0 s: the PC repeats later and later | nothing grows. Afterwards only the missing frames show it; during it `ours_ms` and `beacon_ms` are both large |
| the MAC never announces a PLCP header (`headless`), or takes back bytes that it had counted (`shrinks`) | a few are lost, no gap | no gap | `broken`, if the CPU reads that frame itself. For those that the MAC decrypts the second is only `bad` |
| nobody hears us for 1 s | that time | that time | `lost`, `no_send` |
| new keys, 20 in 1 s, for ours or for everybody | no gap | no gap | `keys` |
| new keys for ours, and our last message about them got lost | 1 s: the access point repeats after that time. 6 s before we kept the old key | the same | `keys` |
| the access point believes that we sleep (`asleep`) | until we send something, whatever it is | the same | nothing grows, `ours_ms` is large and `beacon_ms` small |
| nothing to do for 2 s (`quiet`), so the board sleeps | nothing lost, the first answer up to a beacon later | the same | nothing |
| no beacons for 1 or 3 s | no gap | no gap | nothing, only `beacon_ms` during it |
| no beacons for 7 s | no gap. Before packets counted, too: 3.8 s, as we left after 5 s and joined again | no gap, before 4 to 10 s | `beacon_ms` |
| nothing at all for more than 5 s | until about 3 s after it: we leave and join again. New connections fail, too | longer, the PC repeats later and later | nothing afterwards. Only the log of the chip has "the network is gone", with the times of the last beacon and packet |

`no_send` counts each new try of a frame for which the queue has no room, not frames. The times of TCP are those of lwIP on the PC's side.

### The board

`tests/virtual/build.py` makes `build/virtual/board`, with `CYW_NET_BARE`, `CYW_NET_TIGHT` and `tests/net` as its program. `-DCYW_NET_HTTP=1` adds
HTTP, `-DCYW_NET_MQTT=1` MQTT for `tests/mqtt.py`, with `-DCYW_NET_TLS=1` also for its `--tls`. `--tls` makes a board with TLS and `tests/tls`. They go
to `air.py --board`. Needs clang on a Mac. The broker of `tests/mqtt.py` is a real Mosquitto on the PC.

- **Real code:** of the chip `wmac.c`, `doze.c`, `queue.c`, `cyw_rx.c` and `cyw_ccmp.c` of `firmware/radio` and everything from `firmware/wifi` up (joining, keys,
  encryption, TCP/IP, sockets, TLS), of the Pico everything from `pico/bus/cyw_host.c` up. In place of the rest are `chip/main.c` (start, main
  loop, the functions of the ROM), `chip/radio.c` (tuning), `mac.c` (the hardware of the MAC), `bus.c` (bus, registers, mailbox) and
  `pico/sdk.c` (pico-sdk).
- **The MAC** (`mac.c`) has its registers, shared memory, sample memory, the DMA for received frames, AES, and one channel. A frame takes its time
  there, and the signal, the bytes, `ON_AIR` and the acknowledgement come as long before or after its end as on a board, as far as that was measured. So
  `wmac.c` can be too late here, or not see an acknowledgement: with its version of 8e2c140 `lengths` of `tests/net.py` fails for every fifth
  length, as on a board, and for one more. A frame that begins with a wiped key, with a wrong length, or while the way to the DMA is open ends the board.
- **Time** is that of what the code does: 20 ns for each access to memory and each block of code, 150 ns more for a register of the MAC. Chip and Pico have a clock each,
  and the clock of the PC only holds them back. They stand still while the air decides if a frame was heard.
- **Both halves run in turns** in one thread. The compiler puts a call before every access to memory and into every block of code, and after a
  random number of them the other half goes on, or an interrupt comes. So the Pico can see the memory of the chip between any two accesses. A
  transfer on the bus is single words of 32 bits, as on the real one, and the chip goes on between them. `--seed` changes the order.
- **Every failure can be repeated:** `air.py --record FOLDER` keeps what the boards got from outside, and
  `build/virtual/board 0 0 SOME_FOLDER --replay FOLDER/board0` does exactly the same again, without a network, as often as you like and under
  `lldb`. It ends with an error if the board sends anything else than before, so it needs the same build. The same seed alone does not give the
  same run, as the PC is never equally fast.
- **Mistakes end the board** with a list of functions: undefined behaviour in C, a transaction that the real bus would not take, an address outside
  the chip's memory. A hang ends in a restart by the watchdog, as on a board.
- **Memory that nobody has:** a block of the pool that is given back, and a part of one that is not in use, are filled with `a8 54` here, so
  whoever reads them afterwards gets nonsense. With `build.py --sanitize` (AddressSanitizer, also in BearSSL) the board ends at the first
  access to such memory, and at one between two variables or behind a variable on the stack, by the chip, the Pico over the bus or the
  DMA. Its report comes at the end of the run. It does not see a write that lands inside another variable, nor one from a field of a
  structure into the next field. The time of the board is the same with and without it.

**64 bits:** the chip's code keeps pointers in variables of its own only, so they may be larger. Where the Pico reads an address from the chip's
memory, or gives one, it has 32 bits and is the place in the chip's memory: `CYW_WIFI_ADDRESS()` makes it, and here it is the distance from the
start of the program's variables. What both sides share has types of fixed size. `long` has 64 bits here, so `printf()` of the Pico's half reads
`%lu` as `%u`.

It shows mistakes in the logic, in the protocols, and in what chip and Pico do at the same time. It does not show:

- **The radio:** signals, tuning, `cyw_radio.c`, and everything about the MAC that `mac.c` does not know or only assumes, such as what happens to a
  frame that begins before the last one was dropped. It has no RTS, no aggregates, no other devices on the channel.
- **Exact time:** whether something takes 8 or 12 us in reality must be measured on a board. Code of BearSSL and of the ROM takes no time at all.
  Nor power. The receiver goes off between beacons here too, and hears nothing then, but the beacons are not as punctual as in reality.
- **ARM with 32 bits:** the compiler for the chip, accesses that are not aligned, the order in which a write on the bus becomes visible, memory
  that is too small, and the depth of the stack. The stack and heap numbers of `memory` are made up.
- **Starting the chip:** the program is not loaded over the bus. The PIO program and DMA are not there, and a transfer is over when it has begun.
- **The vendor firmware**, and the builds with lwIP.

### The network

What it cannot show:

- **The TCP of the PC is lwIP's**, not that of a Mac: no timestamps, no window scaling, and it repeats data without SACK. The sizes of segments that a
  program makes with many small `send()` calls may change, as they pass two sockets.
- **Windows:** a Mac keeps up to about 400 KB on a connection with 127.0.0.1, whatever `SO_RCVBUF` says. So a reader that stops stops the board later.
  Only a Python server that sets `SO_RCVBUF` after `bind()` gets a small window, of about 64 KB and that size.
- **RST** comes through in both directions, but data that waits for the other side is lost with it. What matters is when: a program of the PC sees a
  connection as soon as the board asks for it, before the handshake is over.
- **Time:** the PC is not real time. Speeds and the time on air say nothing about a board.
- Datagrams of more than 1472 bytes from the PC, pieces of IP packets, and datagrams of the PC to 255.255.255.255. Those to the
  broadcast address of the network, 192.0.2.255, reach all boards.
