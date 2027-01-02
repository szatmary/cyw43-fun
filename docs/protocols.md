# TCP/IP in the Wi-Fi chip: design

Goal: TCP, UDP, DHCP and DNS run in the CYW43439 next to its vendor firmware (`WIFI` mode). The Pico uses a small
socket API, `cyw_net.h`, and links no network stack (`pico_cyw43_arch_none`).

All network and Bluetooth protocol code runs in the chip. The Pico has only the POSIX-like calls.

[tcpip.md](tcpip.md) is the plan for the next step: one pool of memory in place of rings for each socket, and a small
TCP/IP of our own in place of lwIP. This page tells what runs today.

## Parts

| | |
|---|---|
| `pico/sockets/cyw_net.h` | public API on the Pico. The fixed contract for everything built on top |
| `pico/sockets/cyw_net_types.h` | memory shared by both sides |
| `firmware/lwip` | chip program `cyw_net_chip`: lwIP with the raw API, and the socket table |
| `firmware/ip`, `firmware/sockets` | the same with our own TCP/IP, see [tcpip.md](tcpip.md) |
| `pico/sockets/socket.c` | the API on the Pico |
| `pico/sockets/wifi_vendor.c`, `firmware/vendor` | everything about the vendor firmware: joining on the Pico, Ethernet frames in the chip |
| `firmware/radio`, `firmware/wifi` | an experiment, with the CMake option `CYW_NET_BARE`: the same without the vendor firmware, see [own-firmware.md](own-firmware.md) |
| `firmware/wifi/wpa_key.c` | makes the key of a network's name and password, in `key.c` between everything else: 0.7 s, rounds of the main loop of up to 4 ms. The firmware needs 2.2 s for it, in which the whole chip stands still. Password and key are wiped from the chip program's memory afterwards |
| `pico/http` | HTTP/1.1 client and server, with the CMake option `CYW_NET_HTTP`. Runs on the Pico on top of the sockets, and in the chip for HomeKit; requests are file descriptors |
| `pico/mqtt` | MQTT 3.1.1 client engine, with the CMake option `CYW_NET_MQTT`. Runs on the Pico on top of the sockets; the pings come from the chip |
| `firmware/tls`, `pico/tls` | TLS 1.2 client, with the CMake option `CYW_NET_TLS`: `tls_client.c` is the handshake with BearSSL, micro-ecc and the chip's ROM, `certificates.c` checks the server, `tls_record.c` the records after it; roots, names, random numbers and text that is not checked yet on the Pico |
| `addons/ap` | access point with a DHCP and a DNS server, with the CMake option `CYW_NET_AP`. Both servers run in the chip |
| `addons/mdns` | the device's name and services in the local network (multicast DNS, DNS-SD), with the CMake option `CYW_NET_MDNS`. Runs in the chip, for the Pico (`cyw_mdns.h`) and for protocols in the chip (`net_mdns.h`) |
| `addons/esphome` | the device side of ESPHome's native API for Home Assistant, with the CMake option `CYW_NET_ESPHOME`. Runs in the chip; the Pico has one file descriptor for the device |
| `addons/homekit` | a HomeKit accessory, with the CMake option `CYW_NET_HOMEKIT`, or over Bluetooth LE with `CYW_BT_HOMEKIT`. Runs in the chip; the Pico has one file descriptor, see its [README](../addons/homekit/README.md) |
| `firmware/crypto` | Monocypher, X25519 and Ed25519 in slices, random numbers, and SHA-256 with the chip's ROM |
| `cmake/net.cmake` | library `cyw_net` |

`firmware/lwip/net.h` is how a protocol gets between TCP and the rings of a socket, as `addons/homekit/chip/homekit.c` does for HomeKit (option
`CYW_NET_HOMEKIT`). HTTP and MQTT run on the Pico, and `others.c` keeps them going in every call that looks at a socket.
`addons/ap/chip/ap.c` is the second network interface. Without the options nothing of them is in the program, except about 100
bytes for the choice of the interface. On the Pico, `socket.h` is the inside of `socket.c` for such APIs.

## Data path

- The chip takes **all** IPv4 and ARP frames in `cyw_wifi_on_packet()`, which runs in an interrupt: it only copies
  the frame into a pbuf. `cyw_loop()` does the protocol work.
- Of two ARP answers for one address within a second the first one counts, as in Linux; lwIP would take the last. In the
  network of the tests a second device has the gateway's address: after joining, everything went to it for 5 s.
- Each socket has a receive and a send ring in chip RAM. Each index has one writer. TCP sends straight from the send
  ring (`tcp_write()` without copy); bytes leave the ring when the peer acknowledges them. The receive window is the
  free room of the receive ring, so a slow Pico slows the sender down and nothing is dropped.
- UDP puts a header (address, port, length) before each datagram in the rings. A datagram that does not fit is dropped.
- Control operations are `CYW_CALL()`s that never wait for the network. Results arrive in the socket's state.
- The Pico reads all socket states in one bus read, and wakes the chip with `cyw_ring()` after moving an index.

## HTTP

- `http_conn.c` is the engine, without sockets and clock; `http_in.c` its receiving half. `http.c` puts it between the
  sockets and the application on the Pico, so it also only gets text of TLS that is checked. HomeKit has the same engine
  in the chip.
- A connection has the number of its socket all the time. The library has it while it waits for a request and while it
  ends, the application from `http_accept()` to `cyw_closesocket()`.
- `net_look_at()` runs a round of every HTTP connection whose state it has just read. `cyw_poll()` and `http_accept()` read
  the states of all sockets in one bus read anyway, so they need nothing more. A call that waits for one socket looks at
  the others every millisecond, in one more read.
- Received bytes go into 2 KB for each connection (`HTTP_HEAD_MAX`) on the Pico, where the parser works in place. The
  texts of our own request wait there until TCP has connected.
- Nothing is copied for sending: the engine says what comes next, and it goes straight into the send ring of the chip. A
  chunk only begins when all of it has room there, so its end never depends on what the program does next. The head of
  a reply with a body waits in the ring for the first bytes of the body, to be in one packet with them.
- **Packed replies** (`CYW_NET_HTTP_GZIP`): `http_in.c` notes `Content-Encoding`, and `http_unpack.c` puts `pico/inflate` between
  the ring and `cyw_recv()`. It works from the ring into the window that the program gave, and from there into the buffer of
  the call, so no packed or unpacked byte waits anywhere else. There is one window, and the request that has it is the only one
  that asks for gzip. See [compression.md](compression.md#gzip-for-http).
- **Time limits** only count time in which the program makes calls: pauses between two looks count as at most a second
  (`net_watched_ms()`), and what has come is handled first. The other side did nothing wrong in a pause, its bytes wait.
- **Idle connections** must not keep new clients away while the program is busy. The library marks those without a
  request with `spare`, and the chip gives up the oldest one when it needs its socket, if the Pico has read all that came
  on it. The library sees that the socket is free or has a new parent.
- **More clients than sockets**, with `CYW_NET_TIGHT`: they wait in the chip in the order they came, see "More clients than sockets"
  in [tcpip.md](tcpip.md). While somebody waits, replies say `Connection: close`, and a connection goes when 200 ms have passed
  since its last answer.

`tests/http_native.py` runs all of this on the PC with real connections.

## MQTT

- `mqtt_conn.c` is the engine, without sockets and clock; `mqtt_in.c` its receiving half. `mqtt.c` puts it between the
  sockets and the application on the Pico, as `http.c` does for HTTP, so it only gets text of TLS that is checked.
- The engine and the calls of the application share two rings with records (`mqtt_record.h`), as large as those of a socket.
- A message with QoS 1 stays in the send ring until the broker's PUBACK, and is sent again after `mqtt_reconnect()`.
  The engine does not reconnect on its own.
- A received message with QoS 1 is acknowledged when the application has read it. If the Pico fails before, the broker
  sends it again to a `persistent` client.
- Messages that do not fit in a ring: sending fails with `EMSGSIZE`. Received ones are skipped and acknowledged, or the
  broker would send them again forever; the application gets topic, length and `EMSGSIZE`.
- **Pings** come from the chip (`firmware/sockets/ping.c`), also while the Pico does something else for hours. It knows no MQTT: the
  Pico gives it the two bytes of PINGREQ and the times. It sends them when nothing was sent, or nothing came, for 3/4 of
  the keepalive. If nothing at all comes for `MQTT_REPLY_MS` after that, the connection ends with `ETIMEDOUT`.
- A ping may only stand between two packets. `net_control_t.whole` says up to where the send ring has whole ones. The engine
  only begins a packet when all of it has room there, so it does not stay in pieces while the application is
  busy. The longest message is 3 bytes longer than the ring as a packet. It needs the ring empty, and there is no ping until
  the next call has brought its end.
- PINGRESP goes to the engine, which ignores it: 2 bytes in the ring for each ping that the Pico sleeps through. If the ring
  is more than half full, the broker may have no room to answer. Then it is enough that its TCP acknowledges the ping.
- `cyw_closesocket()` sends DISCONNECT right behind the messages and does not wait for their PUBACK, because nobody would
  send them again. The chip throws away what comes after that; a reset could destroy what is still on its way.
- With `CYW_NET_TIGHT` the chip gives room in small parts, so a message can still be half on the Pico when `mqtt_publish()` has
  put it into the ring. The call then only returns when the chip has all that may go out, and so does `cyw_closesocket()`: a
  program that does something else for minutes must not leave half a packet, as no ping can follow that. A socket that does not
  block goes on in later calls.

`tests/mqtt_native.py` tests the engine and the calls on the PC, `tests/mqtt.py` the whole with Mosquitto and a board: refused users, QoS
0 and 1, kept messages, the will, silence, lengths up to the limit, a broker that restarts, connections that break, and a
second client with the same id. What was seen with Mosquitto 2.1.4:

- A broker that went silent was noticed after 22.5 s with a keepalive of 10 s: 7.5 s until the ping, and `MQTT_REPLY_MS`.
- When connections break, messages come twice if their acknowledgement got lost, as QoS 1 allows: with 3000 in each
  direction and 7 or 8 breaks about 100 to the Pico and up to 21 to the PC. None was lost.
- Its ACL file refuses no subscription: `mqtt_subscribe()` succeeds for a topic that the user may not read.
- By its manual it keeps 1000 messages with QoS 1 for a client that is away or slow, unless `max_queued_messages` is set.
  The test sets it to no limit.

Mochi MQTT 2.7.9, another broker, does two things that MQTT 3.1.1 does not allow: it sends DISCONNECT when it ends a
connection, which is `EPROTO` here, and after a reconnect it sends what was not acknowledged in another order.

### More clients than sockets

While no socket is free, the chip ignores requests for a connection (`net_room()`), and does not reset them. The other
side asks again by itself and gets in when a socket is free. It does not do so for ever: macOS got in after 3 and 6 s
without room, and gave up after 11 to 14 s. So a server has to be done with its clients faster than that, also when lost
frames slow it down.

### Waiting for an acknowledgement

lwIP notices a lost segment by its timer, which has steps of 500 ms by default and waits at least 3 of them, twice as
long after each further loss. The Wi-Fi firmware gives up some frames, more or less of them depending on the access
point and the air, so there were pauses of 1 to 1.5 s, and 4.5 or 10.5 s when the same segment got lost two or three
times. `TCP_TMR_INTERVAL` in `firmware/lwip/lwipopts.h` makes the steps 100 ms now. lwIP gives up a connection after about 5
minutes without an acknowledgement, in place of 20 or more.

`tests/stream.py` has measured that on a Pico W with a PC, 3 sockets, rings of 2 KB and bytes in both directions at
once; the programs took turns. Pauses in the data from the board per minute, and the longest one:

| | minutes, before and after | 1 s or more, before | after | longest before | after |
|---|---|---|---|---|---|
| Wi-Fi firmware without Bluetooth | 3.7, 4.3 | 4.1 | 0 | 2.3 s | 0.5 s |
| with Bluetooth, no LE | 2.5, 1.6 | 1.6 | 0 | 2.0 s | 0.5 s |
| advertising | 2.5, 1.6 | 3.6 | 0 | 1.5 s | 0.7 s |
| one LE connection, always in use | 2.5, 1.6 | 2.4 | 0 | 2.5 s | 0.5 s |
| one LE connection after another | 2.5, 1.7 | 3.2 | 0 | 2.0 s | 0.6 s |
| another access point, without Bluetooth | 1.3, 1.1 | 16.5 | 0 | 3.0 s | 0.9 s |
| 1.2 % dropped by the chip, without Bluetooth | 3.0, 2.3 | 22.7 | 0.4 | 4.3 s | 1.2 s |

Until the first acknowledgement of a connection the wait is 1.5 s, 1 s in these measurements; a first segment that gets
lost can still be a pause of 2 s.

So Bluetooth is not the reason. With 1.2 % dropped the board sends 54 KB/s in place of 34. Pauses of 100 to 250 ms in
both directions at once stay, also without Bluetooth, and they are not from lwIP's timer, see the next section.

### Pauses of 100 to 300 ms: the channel is full

They come from the air and not from this code. All was measured on channel 11 of the network of the tests:

- Two boards that send each other a small datagram every 10 ms stand still together 50 to 106 times a minute for 80 ms
  or more, while the PC sends nothing. So it is not the PC, and not one board. Nearly all packets arrive after the pause:
  they were held back, not lost.
- The longest round of the chip program was 7 ms in these runs.
- A third radio that only listens found the channel busy for 48 % of the time before the board joined. During the
  pauses it was busy for 87 to 90 %, at other times for about 53 %. In 95 of 104 pauses it was over 75 %, but
  only in 15 to 28 % of windows of the same lengths at random moments.
- Much of that is broadcasts and multicasts. The access point sends the same number of them in two of its networks on
  this channel, in rows after a beacon of up to 133 ms with a few ms for each frame. 91 of 104 pauses had such a row in them;
  at random it would be 22 to 47 %. Their number changed between 8 and 20 per second within minutes. Other networks use
  the same channel too.
- 31 to 49 % of the board's requests for the channel (RTS) got no answer during pauses, 15 to 21 % otherwise.

The PC got its answers from the router within 11 ms all the time; it was on 5 GHz, which this chip does not have. A
channel with less traffic and fewer broadcasts in the network should help; that was not tried. An application has to expect such pauses.

The power saving of the radio is not the cause. TCP with the PC, switched on and off in turn, 9 times 25 s each: 41
pauses of 100 ms or more per minute with it, 38 without, and single runs from 12 to 77. The difference changed its sign
between the pairs; a small effect would not show in this. The longest pause was 1.1 s with it and 1.2 s without.

### Silent spells with the vendor firmware: not explained

Seen on one of three boards, always on the access point on channel 11: for a while the chip hears nothing, then all goes on.
Three were long, with transfers that stood still until a time limit: 5 minutes, and two of more than 20 s. One of them was with
lwIP, so it is not our TCP/IP. All three were with the version that also joins WPA3 networks (4d88570). In a second series, old
and new version in turns on that board with a ping every 0.2 s, no long one came again:

| | time | spells of 1.5 s or more |
|---|---|---|
| before WPA3 (43bed84) | 51 min | 1.6, 1.6, 1.7, 1.7, 3.8 s |
| with WPA3 (4d88570) | 51 min | 1.5, 1.6, 1.6, 1.8 s |

So short ones are not from that change. Whether the long ones are is open.

- The board is slow on channel 11: 100 to 280 KB/s there in most runs, up to 480 in a few, with both versions, where the other two
  have 380 to 470. On channel 6 it had 650 and 680 KB/s. It hears the access point on channel 11 best of the three, with -41 dBm.
- No event of the firmware came during the short spells: no lost link, no deauthentication, no attempt to roam, and no beacon clock
  that went back. Nobody recorded the events of the long ones.
- It is not that we name the access point in the request to join. The firmware still roams then: when the access point in use
  vanished, both versions moved to another one with the same name (one run each). A request of the access point to move, and a
  change of its channel, were not tried.
- Without naming it for WPA2, 2 of 4 joins of that board failed with `EIO`: our next search did not end. Probably the firmware was
  still trying another access point by itself. So that is no way out.

### Size of the send ring

The send ring limits how much is on its way. 4096 bytes are less than three full segments, too few for the three
duplicate acknowledgements of a fast retransmission, so a lost segment mostly waits for the timer. For programs that send
a lot, `CYW_NET_SOCKETS=4` with `CYW_NET_TX_BYTES=8192` is faster. Sent from a Pico W to a PC, 8 transfers each in a
busy room, median and range in KB/s:

| send ring | no frames lost | 1.2 % lost | 5 % lost |
|---|---|---|---|
| 4096 (default) | 270 (237 to 329) | 43 (27 to 91) | 15 (7 to 27) |
| 8192 | 394 (263 to 495) | 128 (66 to 507) | 73 (17 to 396) |

This was measured with lwIP's slow timer, see above. With the fast one, 4096 bytes and 1.2 % lost gave 82 to 187 KB/s
in two runs.

It costs 4.5 KB of chip memory for each socket, which is not there for 8 sockets. Smaller segments, 1024 or 536 bytes
with the ring of 4096, did not help enough to be an option.

## TLS

`firmware/lwip/tls.c` sits between TCP and everything above it. `net.c` calls `net_writable()`, `net_write()` and
`net_flush()` the same with and without it, and the Pico only gets plain text. The API is in `pico/tls/cyw_tls.h`.

- **Sending.** Without TLS, bytes go from the send ring to TCP without a copy. A record of up to 1 KB is encrypted in a
  buffer of the connection and copied by lwIP. The layer remembers where each record ends, and reports its plain bytes as
  acknowledged when TCP has all of it, so the rings, and QoS 1 of MQTT, work as without TLS. A goodbye (close_notify) goes before the FIN.
- **Receiving.** A record has up to 16 KB, and its tag, which tells if it is genuine, comes last. BearSSL stores all of it
  first. `tls_record.c` decrypts it in place in lwIP's packets as they arrive and keeps the running tag. Only the text
  goes on, without headers, nonces and tags and without gaps, and each packet is free when its bytes are used.
- **Text that may be forged** goes through the receive ring at once, up to `rx_ahead`. `rx_in` follows when the tag was
  right. The application never gets more than that: every read and `POLLIN` go by `rx_in`. So that a long record does
  not fill the ring, the Pico collects its text in a holding buffer (`pico/tls/tls.c`) in every call that looks at the socket.
  Genuine text makes room as soon as it is read, and short records do not go through this buffer at all. If the tag is
  wrong, the connection is over with `EBADMSG`, and the application has got nothing of that record.
- **The holding buffer** has 16 KB less the receive ring, because the last part of a record can wait in the ring. Each
  connection has its own, always there. In a shared one a server that stops in the middle of a record would hold up the
  other connections, and memory from the heap could be missing in the middle of a transfer.
- A program that makes no calls for a while only slows the connection down: the ring fills, and TCP's window closes.
- **Handshake.** BearSSL checks certificates and keys inside of one call. In a handshake that call has a stack of its
  own, and gives the main loop a turn every 5 ms between the steps of the calculations, and while it waits for a root.
  One handshake runs at a time, and its memory is there once: BearSSL's client (3.4 KB), its input (0.8 KB) and the stack.
  Afterwards a connection only has its keys. Others wait with an open TCP connection; that does not count for their
  limit of 15 s.
- **Keys.** A connection keeps 32 bytes of key and 12 of nonce for each direction. AES needs 260 bytes more for a key that is
  ready for use; they are there once, for the direction used last. To make them again takes 29 us with AES-128 and 35 us with
  AES-256, 1.2 and 1.3 % of the time for a record of 1 KB (measured on a Pico W), and only when another connection or
  direction had its turn. ChaCha20 needs nothing like it.
- **Records of 16 KB** are always expected. A client can ask for smaller ones (max_fragment_length, RFC 6066), but of 19 well
  known servers, asked once each, 9 did not agree, among them those of Google, Amazon, Cloudflare and Netlify, and records
  of 16 KB came from some of these. So that way is needed in any case, and then it is the only one.
- After the handshake a server can send alerts and ask for a new handshake, which is declined. `tls_record.c` takes alerts
  that are complete in one record; BearSSL would also take one that is cut into two.
- **Roots** are in the Pico's flash. The chip puts the hash of a name into `question`, and every call on the Pico that
  looks at a socket answers with `tls_root()`.
- **The program can decide about a server** with `cyw_tls_on_verify()`, for one connection. The question goes the same way, with the
  first fault of our own check and the SHA-256 of the server's key, and the answer is `tls_decide()`. What makes it safe:
  - BearSSL stops at the first fault and then gives no key. So `certificates.c` reads the key from the certificate itself, and both the
    hash and the check of the signature in the handshake use these bytes. A server that shows the certificate of another one fails.
  - A wrong date does not end the check, so `ESTALE` comes only if all else was right. Any other fault can hide more.
  - A session keeps the hash and the fault. The program is asked before the chip offers it to the server; if it refuses, there is a
    full handshake and it is asked again. A session that was allowed against our check is never used for a connection without
    the program's decision.
- **Time** comes from SNTP in the chip (`firmware/sockets/clock.c`) or from `cyw_tls_time()`. SNTP is not authenticated: who can forge
  its answers can make an old certificate look valid, but not one of another name or root.
- **Sessions** of the last two servers stay in the chip, to go on with them. The certificate is not checked again then, so
  a session is used for 24 hours at most, the limit that RFC 5246 suggests, and not after the first end of a certificate
  in the chain. Going on with it does not extend that.
- **Random numbers**, for TLS and for all the other protocols, start from `cyw_random()` (`pico/random`): BLAKE2b of 1536 bits of the
  Pico's ring oscillator. TLS puts them in an HMAC-DRBG at its first use. `pico_rand` is not used for this: on the RP2040 it has
  one reading of 64 bits of the oscillator, and a generator that can be calculated backwards.
- A connection without a goodbye of the server ends with `ECONNRESET`, never as a normal end.

Measured on a Pico W with a PC as the server, 3 sockets, rings of 4 KB and one TLS connection, the defaults with TLS:

| | |
|---|---|
| new connection, P-256 | 0.25 to 0.32 s, before P-256 had pauses, which make it a quarter slower; with the last session 0.04 to 0.07 s |
| chains with RSA-4096 or P-384 | 0.35 to 0.9 s |
| 1 MB | 150 to 260 KB/s received, 100 to 190 KB/s sent, depending on the cipher |
| longest round of the main loop | 63 ms: one signature with P-256, which had no pauses then. With them not measured yet; 33 ms calculated, for X25519 |
| chip program | 159 KB, with and without HTTP; 160 KB with MQTT |
| heap left for the firmware, joined | 78 to 82 KB |
| flash | 60 KB more, 41 KB with `CYW_FIRMWARE_COMPRESSED` |

The loader refuses programs over about 194 KB. With `CYW_NET_TLS_CONNECTIONS=2` the program has 170 KB, with 3 and
`CYW_NET_PACKETS=6` 166 KB.

Not there: TLS 1.3, servers, client certificates, IP addresses as names, revocation. TLS does not fit into the
chip together with Bluetooth, ESPHome or HomeKit; CMake refuses that.

## WPA2 and WPA3

- The list of the driver only says "WPA2 or later" of a network. So `cyw_net_join()` searches the name itself, and `offer.c`
  (in `pico/sockets/`) reads in the answers how the password can be proven: SAE, that is WPA3, or something else. The strongest access point
  with WPA3 is taken, and if none has it, the strongest at all. The search runs while the chip makes the key of WPA2, and
  the firmware is then told channel and address, so that it need not search all channels again.
  Joining the home network of the tests, which has no WPA3, takes 0.9 to 1.1 s since then, before it was 1.5 to 1.8 s
  (12 joins each, in turns on the same board, until there is an address).
- WPA3 needs the password itself, a finished key is only good for WPA2.
- **No step down.** WPA2 lets everybody who hears the start of a connection, or plays the access point, try passwords at
  home for as long as they like; WPA3 does not. The rule: if one access point with this name has WPA3, this call of
  `cyw_net_join()` only takes WPA3, also in its later tries. Once the board has joined a name with WPA3, that holds until
  the next start, for the last four such names. Getting back after a loss only takes what the join has used.
- What the rule does not do: a board that has never joined the network, or has restarted, and hears only a fake one with WPA2
  believes it. Nothing is saved over a restart. A finished key always means WPA2. A network that has lost its WPA3 on
  purpose needs a restart of the board; `cyw_net_join()` gives `EOPNOTSUPP` until then. Having seen WPA3 is not enough for
  the lasting part, because then anybody could lock the board out of a network with WPA2 by showing its name once.
- Two others would go down by themselves. The driver of pico-sdk switches to the first WPA when an access point does not
  fit; `wifi_vendor.c` takes that back. The firmware also takes WPA2 when it is asked for WPA3 only and the access point has only
  WPA2; its variable `sae_transition_mode`, on by default, allows that, and `wifi_vendor.c` switches it off. Measured against an
  access point with only WPA2: with 1 the board joins it, with 0 it does not.
- The PC test of `offer.c` is in `tests/ap_native.py`, the cases `wpa3` and `no_step_down` of `tests/ap.py` join our own
  access point. No router with WPA3 was there to test with.

Measured between two boards: with the right password there are keys 1.7 s after the request, about 1 s of that for SAE, in
which the chip stands still for up to 0.46 s at a time. WPA2 against an access point with only WPA3 is refused (reason 43).

A wrong password ends with an `AUTH` event of status 1 and reason 16 after 6.6 s, against the access point of the same
firmware. In the code of the firmware that reason only comes from the timers for SAE (ROM 0x87d184 and 0x87df5c): the other
side has stopped answering. That one is busy looks the same. So `cyw_net_join()` tries again and gives `EACCES` when the time
is over. Reason 15 is what an access point sends that refuses the password, and is `EACCES` at once; the firmware passes on
such codes as they come (read), but none of ours sends it, so that is not tested. When the frames are not even acknowledged, the
event has status 5 (read), and that is no sign of a wrong password.

**Old sessions.** After a join with WPA3 the firmware keeps the session for the address of that access point, and next time shows
it instead of proving the password again. When the access point has been opened anew it refuses that (reason 53). The
firmware then asks once more, still without the proof, and our access point takes it and sends no keys: 6.9 s are lost, and the end
looks like a failed key exchange. So `cyw_net_join()` makes the firmware forget its sessions before each join; a change of
`sae_password` does that (ROM 0x87d436). A failed key exchange after WPA3 is not taken for a wrong password.

The firmware can also begin to join by itself while `cyw_net_join()` searches. It then ends the search with status 10, which the
driver does not know as an end. `wifi_vendor.c` notices it and waits for that join.

**Leaving.** With protected management frames, which WPA3 always has and WPA2 when both sides can, our access point does not hear
that the firmware leaves. It refuses the next join for the moment (reason 30), which the firmware of the board takes for a yes, and the join takes
8.7 s. So `wifi_vendor.c` sends a deauthentication before it leaves: the access point hears it after 5 ms, and the next join takes 1.5 s.
After it, or a disassociation with address and reason, does not help.

**An access point that begins anew.** One that is back within a second does not know its devices any more, and nothing tells
them. It answers whoever sends with a deauthentication, so a device with WPA2 that only waited for data did not notice in
45 s. The firmware has an event for it, number 22: the clock in the beacons went back. It came in 69 of 70 restarts, at most
1.3 s after them. Then our program in the chip announces our address once (ARP), and the answer to that ends the link.
Measured from the event, with an access point that went without a word:

| | the link is down | and up again | tries |
|---|---|---|---|
| WPA2 | after 1 to 20 ms | after 7.1 s | 8 of 8 |
| WPA3, alone or with WPA2 | after 5.2 s | after 13.1 s | 10 of 10 |

Without our frame WPA2 noticed in 3 of 12 tries. With WPA3 a deauthentication is not protected and so not believed: the
firmware first asks the access point itself, for 5 s. The firmware does not call the link down while it asks to be taken
back, so `wifi_vendor.c` does when the deauthentication comes. Our program on the Pico hears of the event in the next call of
ours, so up to a second later while one waits. The time until the link is up again is lost because the firmware asks to be
taken back first, and gets no keys.

Our own access point says goodbye to everybody before it closes, if it has devices. It then stays open for one DTIM interval,
which it asks the firmware for (102 ms), as sleeping devices only listen then: after 20 ms 1 of 6 had heard it, after 60 ms
3 of 6, from 110 ms on 18 of 18. Devices with WPA3 mostly do not believe it, and notice as above.

The event only counts with the address of our access point, and we ask at most once in 5 s. Beacons are not protected, so
somebody in range can forge that address too. All they get from us is that one frame each 5 s: the real access point
still knows us and has no reason to end the link. They cannot make us join again with it. With WPA2 they can do that
without us, with a forged deauthentication; only protected management frames, as with WPA3, help against it.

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
  `wifi_vendor.c` keeps them from it.
- `addons/ap/ap.c` gives the access point a MAC of its own, that of the station with other bits in the first byte. The driver of
  pico-sdk leaves both the same one. That works until the board joins a network; from then on the chip reports no more
  when a device of the access point falls asleep or wakes up (the register with these reports, 0x18001140, does not
  change any more), and the firmware keeps what it knew last. A device that was asleep gets nothing: its packets wait in
  a queue and expire. One that joins later counts as awake, so what comes while it sleeps is lost, broadcasts too, and
  sometimes the offer of the DHCP server. Measured with a second Pico W that is silent and saves power, while the board
  is in another network:

  | arrived | the same MAC | its own MAC |
  |---|---|---|
  | datagrams, device was there before | 0 of 40 | 139 of 140 |
  | datagrams, device joined later | 14 of 100 | 390 of 390 |
  | broadcasts, device joined later | 0 of 100 | 183 of 190 |

  With the same MAC 2 of 90 joins within 10 s failed, with its own none of 71; that difference alone would prove nothing.
- A Pico W that has lost an access point asks for a reassociation when it is back. The firmware of our access point
  accepts that, but never sends keys. `wifi_vendor.c` notices that none came, leaves and joins anew.
- `cyw_net_ap_stations()` asks the firmware for the devices that have their keys. The list of the driver also has those
  with a wrong password.
- The firmware needs about 8 KB more with an access point and one device. So the receive rings are smaller with this
  option, otherwise the program does not fit together with HTTP.
- `addons/ap/dhcp_server.c` and `dns_server.c` have neither sockets nor a clock, `chip/ap.c` connects them with lwIP. A device
  can only ask for its own MAC, so it cannot use up all addresses. A new address is offered only if nobody answers to ARP.
- `cyw_net_ap_security()` has WPA3 alone or together with WPA2. WPA2 alone stays the default: every device knows it, and with
  both the firmware needs the password instead of the finished key, so it makes the key again for every device that joins
  with WPA2, which takes 2.2 s in which the chip stands still. With WPA3 the firmware refuses another password while its
  radio is on (`sae_password`, ROM 0x87d436), and the driver does not pass on errors of the firmware: measured, the
  first password stayed valid. So `cyw_net_ap()` turns the radio off for about 0.1 s when that password changes, and gives `EBUSY`
  while the board is in a network itself, which would be lost.
- The DHCP server tells of no gateway and no DNS server unless the portal is on. Option 114 (RFC 8910) is not sent, because
  the address in it has to be https.
- Multicast DNS only works in the station's network. Devices of the access point get no answer to names with `.local`.

`tests/ap_native.py` tests both servers on the PC, `tests/ap.py` the whole with two boards.

## New WPA2 keys

An access point can give its devices new keys while they are connected. The group key encrypts broadcasts and multicast,
the pairwise keys everything else. The firmware of the station does this alone and reports each new key with the event
`PSK_SUP`, status 6, the same as after joining. `socket.c` changes nothing then: link, address and sockets stay.

The firmware of our access point never renews a key, and no command for it was found. With `CYW_NET_REKEY`,
`tests/net/rekey_chip.c` makes its authenticator do it. Measured with two boards on 1 January 2027:

- New group keys did no harm. 24 MB over TCP, half in each direction, arrived with a new key every 2 to 5 s, in 10.2 to
  11.9 s for 6 MB; without new keys it was 9.1 to 12.3 s. After each of 10 renewals 10 of 10 broadcasts arrived. When the
  access point used a new key that it had not told, none of 50 did, so the test would notice a wrong key.
  An earlier run, with DHCP leases of 60 s, lost a TCP connection while keys were renewed, and two HomeKit runs lost theirs
  without new keys. That was the lease, see below.
- **Short DHCP leases.** lwIP counts leases in steps of 60 s. One of 60 s was over at the first step and never renewed: the
  address was gone for 0.4 s (two boards), and with it the connections. It counts in steps of 1 s now. That wakes nobody: lwIP
  has no alarm, it looks at its times whenever the chip is awake. Our own client (`firmware/ip/dhcp.c`) lost the address when one
  message got lost, as it waited at least 60 s for an answer also with a short lease. Both renew after half of the time, then after
  half of what is left. On a PC they keep the address with leases of 10 s, 60 s, 10 minutes and a day, also when two
  messages in a row get lost at each renewal. 10 s is the shortest lease that we support, and the least that our access point can give.
- While there was TCP traffic, the access point did not take the answer to 7 of 13 new group keys, though the station
  reported each one. Why is not known. Ours ignores that; another access point may sign the device off.
- New pairwise keys can end the connection. While the station was sending, 2 of 2 renewals did: the firmware reported the
  new keys, then frames that it could not decrypt (`ICV_ERROR`), and the driver joined again. Open TCP connections did not
  survive. The supplicant in the ROM installs the new keys right after it has queued its last message, so that one
  may leave with the new key, which the access point does not have yet. That is read from the code, not measured.
- At other times a renewal of the pairwise keys seldom completes: it did in one run, ended the connection in two others,
  and mostly the station did not react to the first message, so the old keys stayed in use. That also happened in all 5
  renewals while the access point was sending. Why is not known.

`tests/rekey.py` repeats this. Nothing was measured with the access point of another maker.

## HomeKit

- `hk_pair.c` (pairing) and `hk_values.c` (the accessory's values) know no transport. `hk_ip.c` puts them on HTTP with
  HomeKit's own encryption, with the HTTP engine of `pico/http`; `hk_ble.c` and `hk_ble_air.c` put them into GATT values and
  the advertisement. All of it without sockets and clock; `addons/homekit/chip/homekit.c` connects it to lwIP, and
  `addons/bluetooth/chip/homekit.c` to the GATT server.
- Over Bluetooth, the state number of the advertisement must never go back, also not after a restart. It is
  also the nonce of the broadcasts. The store has a limit, 96 ahead when it is set, and the number starts there after a
  restart. A new limit is saved when 32 are left, so the flash is written once in 64 changes, and the number never
  passes a limit that is not saved yet.
- The connections never get to the Pico. Encrypted requests are decrypted in place in the receive ring; replies wait in
  the send ring until they are acknowledged. The Pico has only the listening socket, whose rings carry the description
  of the accessory and the pairings.
- No calculation runs longer than a few ms at a time: pair-setup needs seconds of big-number arithmetic (SRP with 3072
  bits), done in slices by `hk_work()`, partly before a phone asks. X25519 and Ed25519 are in slices too, see
  `firmware/crypto/crypto_slices.h`. Only the check of a signature, which has no secrets, takes a time that depends on the data.
- The pairings are in the Pico's flash, and the chip only uses what is saved there: a change is prepared next to the
  ones in use (`hk_change_t`) and counts when the Pico reports success. So nothing has to be undone after an error.
  After 5 s without an answer it has failed too. The Pico may still save it then, so the chip has the store without
  the change saved after it.

`tests/homekit_native.py` and `tests/homekit_ble_native.py` test the engine on the PC, `tests/homekit_ble.py` the chip
program in an emulator, `tests/homekit_board.py` and `tests/homekit_ble_board.py` all of it on a board.

## Multicast DNS

- `addons/mdns/mdns.c` works on lwIP's UDP and IGMP. lwIP has a responder of its own; with it the program grows by 21.6 KB,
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
