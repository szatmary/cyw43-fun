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
| `tls/` | TLS 1.2 client, with the CMake option `CYW_NET_TLS`: `tls_client.c` with BearSSL, micro-ecc and the chip's ROM, also used by `examples/tls`; roots, names and random numbers on the Pico |
| `net.cmake` | library `cyw_net` |

`chip/net.h` is how a protocol gets between TCP and the rings of a socket; `chip/http.c` does so for HTTP
(option `CYW_NET_HTTP`), `chip/mqtt.c` for MQTT (`CYW_NET_MQTT`). Without the options nothing of them is in the program. On the Pico, `socket.h` is the inside of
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

## TLS

`chip/tls.c` sits between TCP and everything above it. Plain sockets, HTTP and MQTT call `net_room()`, `net_write()` and
`net_flush()` and get their `received()` with plain text; none of them knows about TLS. The API is in `tls/cyw_tls.h`.

- **Sending.** Without TLS, bytes go from the send ring to TCP without a copy. A record is encrypted in BearSSL's
  buffer and copied by lwIP. The layer remembers where each record ends, and reports its plain bytes as acknowledged when
  TCP has all of it, so the rings, and QoS 1 of MQTT, work as without TLS. A goodbye (close_notify) goes before the FIN.
- **Receiving.** A record of up to 16 KB can only be checked when it is complete, so it needs 16.7 KB for each
  connection. Received packets wait in lwIP's buffers until BearSSL takes them. Plain text that has no room in the ring
  stays in BearSSL's buffer, and TCP's window closes.
- **Handshake.** BearSSL checks certificates and keys inside of one call. In a handshake that call has a stack of its
  own, and gives the main loop a turn every 5 ms between the steps of the calculations, and while it waits for a root.
  One handshake runs at a time; others wait for it, with their connection open.
- **Roots** are in the Pico's flash. The chip puts the hash of a name into `root`, and every call on the Pico that
  looks at a socket answers with `tls_root()`.
- **Time** comes from SNTP in the chip (`chip/clock.c`) or from `cyw_tls_time()`. SNTP is not authenticated: who can forge
  its answers can make an old certificate look valid, but not one of another name or root.
- **Random numbers** start from 1536 bits of the Pico's ring oscillator, at the first use of TLS, in an HMAC-DRBG.
  `pico_rand` is not used for this: on the RP2040 it has one reading of 64 bits of the oscillator, and a generator
  that can be calculated backwards.
- A connection without a goodbye of the server ends with `ECONNRESET`, never as a normal end.

Not there: TLS 1.3, servers, client certificates, IP addresses as names, revocation. TLS and Bluetooth do not fit together.

## Tests

`tests/net` is a test program for the board, driven over USB by `tests/net.py`, with the PC as the peer on the same
network. The chip can drop a share of the received and sent frames (`cyw_net_chip_write_loss()`, in 1/256), so
retransmission is tested too. Name and password of the network are sent over USB and never stored.
