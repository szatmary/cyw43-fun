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
- `ap/dhcp_server.c` and `ap/dns_server.c` have neither sockets nor a clock, `chip/ap.c` connects them with lwIP. A device
  can only ask for its own MAC, so it cannot use up all addresses. A new address is offered only if nobody answers to ARP.
- The DHCP server tells of no gateway and no DNS server unless the portal is on. Option 114 (RFC 8910) is not sent, because
  the address in it has to be https.

`tests/ap_native.py` tests both servers on the PC, `tests/ap.py` the whole with two boards.

## Tests

`tests/net` is a test program for the board, driven over USB by `tests/net.py`, with the PC as the peer on the same
network. The chip can drop a share of the received and sent frames (`cyw_net_chip_write_loss()`, in 1/256), so
retransmission is tested too. Name and password of the network are sent over USB and never stored.
