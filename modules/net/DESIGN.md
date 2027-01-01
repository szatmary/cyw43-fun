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
| `net.cmake` | library `cyw_net` |

`chip/net.h` is how a protocol gets between TCP and the rings of a socket; `chip/http.c` does so for HTTP, with the
option `CYW_NET_HTTP`. Without the option nothing of it is in the program. On the Pico, `socket.h` is the inside of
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

## Tests

`tests/net` is a test program for the board, driven over USB by `tests/net.py`, with the PC as the peer on the same
network. The chip can drop a share of the received and sent frames (`cyw_net_chip_write_loss()`, in 1/256), so
retransmission is tested too. Name and password of the network are sent over USB and never stored.
