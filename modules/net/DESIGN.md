# TCP/IP in the Wi-Fi chip: design

Goal: TCP, UDP, DHCP and DNS run in the CYW43439 next to its vendor firmware (`WIFI` mode). The Pico uses a small
socket API, `cyw_net.h`, and links no network stack (`pico_cyw43_arch_none`).

All network and Bluetooth protocol code runs in the chip. The Pico has only the POSIX-like calls.

## Parts

| | |
|---|---|
| `cyw_net.h` | public API on the Pico. The fixed contract for everything built on top |
| `cyw_net_types.h` | memory shared by both sides |
| `chip/` | chip program `cyw_net_chip`: lwIP with the raw API, and the socket table |
| `socket.c` | the API on the Pico |
| `http/` | HTTP/1.1 client and server engine. Runs in the chip; the Pico opens requests as file descriptors |
| `mqtt/` | MQTT 3.1.1 client engine, with the CMake option `CYW_NET_MQTT`. Runs in the chip; the Pico has a file descriptor for each broker |
| `ap/` | access point with a DHCP and a DNS server, with the CMake option `CYW_NET_AP`. Both servers run in the chip |
| `mdns/` | the device's name and services in the local network (multicast DNS, DNS-SD), with the CMake option `CYW_NET_MDNS`. Runs in the chip, for the Pico (`cyw_mdns.h`) and for protocols in the chip (`net_mdns.h`) |
| `esphome/` | the device side of ESPHome's native API for Home Assistant, with the CMake option `CYW_NET_ESPHOME`. Runs in the chip; the Pico has one file descriptor for the device |
| `crypto/` | Monocypher, X25519 in slices, random numbers, and SHA-256 with the chip's ROM |
| `net.cmake` | library `cyw_net` |

`chip/net.h` is how a protocol gets between TCP and the rings of a socket; `chip/http.c` does so for HTTP
(option `CYW_NET_HTTP`), `chip/mqtt.c` for MQTT (`CYW_NET_MQTT`). `chip/ap.c` is the second network interface. Without the options nothing of them is in the program. On the Pico, `socket.h` is the inside of
`socket.c` for such APIs.

## Data path

- The chip takes **all** IPv4 and ARP frames in `cyw_wifi_on_packet()`, which runs in an interrupt: it only copies
  the frame into a pbuf. `cyw_loop()` does the protocol work.
- Each socket has a receive and a send ring in chip RAM. Each index has one writer. TCP sends straight from the send
  ring (`tcp_write()` without copy); bytes leave the ring when the peer acknowledges them. The receive window is the
  free room of the receive ring, so a slow Pico slows the sender down and nothing is dropped.
- UDP puts a header (address, port, length) before each datagram in the rings. A datagram that does not fit is dropped.
- Control operations are `CYW_CALL()`s that never wait for the network. Results arrive in the socket's state.
- The Pico reads all socket states in one bus read, and wakes the chip with `cyw_ring()` after moving an index.

## MQTT

- `mqtt_conn.c` is the engine, without sockets and clock; `mqtt_in.c` its receiving half. The glue moves the bytes
  between it and lwIP, see `mqtt_conn.h`. `mqtt_args.c` checks arguments on the Pico.
- The rings have records instead of raw MQTT (`mqtt_record.h`). Topic and data go to TCP straight from the send ring.
- A message with QoS 1 stays in the send ring until the broker's PUBACK, and is sent again after `mqtt_reconnect()`.
  The engine does not reconnect on its own.
- A received message with QoS 1 is acknowledged when the Pico has read it. If the Pico fails before, the broker
  sends it again to a `persistent` client.
- Messages that do not fit in a ring: sending fails with `EMSGSIZE`. Received ones are skipped and acknowledged, or the
  broker would send them again forever; the Pico gets topic, length and `EMSGSIZE`.

`tests/mqtt_native.py` tests the engine on the PC.

## Access point

- The firmware has one interface object for each network. Where received packets go to the Pico, the sender is the device
  of the station or that of the access point, see `cyw_wifi_interface()`. `fw_packet_send()` takes the interface object;
  `fw_interface()` finds it in the table of networks that the firmware keeps. Code in the ROM uses the same table, so it
  is the same for both firmwares.
- lwIP has two interfaces then. `net_route()` sends a reply out where the question came in, also if both networks have the
  same addresses. Packets are not forwarded between them.
- Frames from one device of the access point to another are forwarded by the firmware. The program sees only what is for
  the board, and broadcasts.
- The driver of pico-sdk takes events of the access point for its own connection, for example a device that leaves.
  `socket.c` keeps them from it.
- `ap/wpa_key.c` makes the key of name and password on the Pico, once, in 0.6 s. The firmware can do that too, but it
  does it again for everybody who joins, and the whole chip stands still meanwhile, measured 2.2 s: joining took 5.2 s
  instead of 3.0 s, and calls of the Pico failed.
- The firmware needs about 8 KB more with an access point and one device. So the receive rings are smaller with this
  option, otherwise the program does not fit together with HTTP.
- `ap/dhcp_server.c` and `ap/dns_server.c` have neither sockets nor a clock, `chip/ap.c` connects them with lwIP. A device
  can only ask for its own MAC, so it cannot use up all addresses. A new address is offered only if nobody answers to ARP.
- The DHCP server tells of no gateway and no DNS server unless the portal is on. Option 114 (RFC 8910) is not sent, because
  the address in it has to be https.
- Multicast DNS only works in the station's network. Devices of the access point get no answer to names with `.local`.

`tests/ap_native.py` tests both servers on the PC, `tests/ap.py` the whole with two boards.

## Multicast DNS

- `mdns/mdns.c` works on lwIP's UDP and IGMP. lwIP has a responder of its own; with it the program grows by 21.6 KB,
  with this one by 10.6 KB, and lwIP's has no goodbye. This one sends a packet for the host and one for each service.
- `cyw_resolve()` asks for names with `.local` with lwIP's DNS client. That works without the option.
- The Wi-Fi firmware only passes on multicast frames whose address the driver has set. Measured with the filter set and
  not set in turn, four times each: 192 of 200 multicast queries answered with it, none of 200 without.
- Multicast frames are not acknowledged on the air, so everything that matters is sent two or three times.

`tests/mdns_native.py` tests it with lwIP on the PC.

## ESPHome native API

- `esphome_conn.c` is one connection: frames, handshake, messages. `esphome_device.c` has the entities with their states
  and the messages about them, `esphome_noise.c` the encryption (Noise_NNpsk0_25519_ChaChaPoly_SHA256), `protobuf.c` the
  little of Protocol Buffers that is needed. None of them knows sockets or a clock; `chip/esphome.c` is the glue.
- The listening socket is the device. Its send ring has records with states and lines of the log, its receive ring one
  record for each command (`esphome_types.h`). Connections never come to the Pico and use their own rings as buffers.
- The chip keeps the last state of each entity. A connection only has a bit for each entity it has not told yet, so a
  slow client gets the newest state and not all of them, and it does not hold up the others.
- A wrong key is found before any X25519. The two X25519 of a handshake (a pair of keys, made in advance, and the
  exchange) run in slices between the rounds of lwIP, one calculation at a time.
- Commands are checked in the chip. If the Pico does not fetch them, the ring gets full and the clients have to wait.
- Numbers and fields of the messages come from ESPHome's `api.proto`, the frames from the Python client aioesphomeapi.
  Nothing comes from the source of ESPHome's firmware, which has another licence.

With it the chip program grows by 33 KB, 10.6 KB of that for multicast DNS: 146 KB with 9 sockets and rings of 2 KB,
the defaults with this option.

`tests/esphome_native.py` tests it on the PC with aioesphomeapi, the client of Home Assistant, and with random input.

## Tests

`tests/net` is a test program for the board, driven over USB by `tests/net.py`, with the PC as the peer on the same
network. The chip can drop a share of the received and sent frames (`cyw_net_chip_write_loss()`, in 1/256), so
retransmission is tested too. Name and password of the network are sent over USB and never stored.
