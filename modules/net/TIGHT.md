# One tight program in the chip: design

State: the TCP/IP core (`tcpip/`) is written and tested on a PC. Nothing uses it yet; the chip still runs lwIP as
[DESIGN.md](DESIGN.md) says. **Measured** numbers are marked so, all others are calculated or estimated.

## Result

| | today | pool, with lwIP | pool, own TCP/IP |
|---|---:|---:|---:|
| data buffers in the program, 8 sockets | 114 KB | 12 KB | 12 KB |
| code of the same functions, -Os, measured | 21.1 KB | 21.1 KB | 9.2 KB |
| state and heap of the stack | 12 KB | about 7 KB | 1.8 KB (measured) |

The pool saves most of it, and would do so with lwIP as well, if the firmware's packets can be lent as described below.
The own TCP/IP saves about 17 KB more, and some 3 KB with a smaller DHCP and DNS client. **Recommendation: use it**, for
that, and because the pool needs things that lwIP does not have: a window promised from what all sockets together have
free, and data to send that is cut anew for every segment, without a list of segments. **The risk** is a new TCP that has
only met itself, lwIP and hand-made segments so far. Before it replaces lwIP it has to run on boards against macOS, Linux,
Windows, phones and real servers, over hours and with bad radio.

## Memory

KB for the program in the chip. "Today" for 4 and 8 sockets is from the builds, for 16 it is calculated and does not fit.

| | 4 sockets | 8 | 16 | TLS + HTTP + MQTT, 3 sockets |
|---|---:|---:|---:|---:|
| today | 118 | 170 to 175 | about 270 | 189 |
| TCP/IP | 9.2 | 9.2 | 9.2 | |
| DHCP, DNS, IGMP (estimate) | 3 | 3 | 3 | |
| calls, status, main loop, start (estimate from today's) | 10 | 10 | 10 | |
| stack | 4 | 4 | 4 | |
| state of connections and tables | 1.3 | 1.8 | 2.9 | |
| lists for the Pico (estimate) | 0.6 | 1 | 2 | |
| blocks to send, 520 bytes each | 8 (16) | 12 (24) | 20 (40) | |
| **after, packets in the firmware's pool** | **36** | **41** | **51** | **about 110** |
| packets that may wait | 12 | 24 | 40 | 24 |
| after, if the firmware can lend none (1.5 KB each) | 54 | 77 | 111 | about 146 |

TLS + HTTP + MQTT: 189 KB less rings (24), lwIP's packets (18), heap and tables (12), code (15) and MQTT's buffer for a
whole record (16), plus blocks (6) and state (2). It is the roughest of these numbers.

One connection takes 136 bytes of state (lwIP: 164, and more for each segment), and packets and blocks only
while there is data in them. An idle one has none.

## Receiving: the data stays in its packet

- The firmware gives us a packet. The interrupt only puts its address in a queue. The main loop calls `tip_input()`, and
  the packet stays where it is until the Pico has its data. Its description (`tip_piece_t`, 20 bytes) lies over the
  headers that are not needed any more, so waiting data takes no other memory.
- A small segment is copied behind the data of the last packet if it fits there. So two packets next to each other always
  hold more than one packet could: a peer that sends single bytes cannot use up the pool.
- Small datagrams share a packet too. Each has its own description in front of its data, as it has to keep its borders.
- Segments after a gap are kept. They are within the window that the connection was promised, so they cost nothing extra.
  When the missing segment comes and there is no packet left for it, the latest one of them goes.

### How the Pico reads it

Each piece is one range of memory: an address and a length fit into one word, 19 and 11 bits. Each socket has a short
list of them in the status, and the Pico reads the list only when the status says that there is data.

- Order, as in `publish()` today: first the pieces, then the count that makes them valid. The Pico reads in the other
  order. It tells how much it has read in one counter, and only then the chip frees packets. So none is freed while it is read.
- Cost: at about 31 MHz with one data line, 1460 bytes take about 0.5 ms, and a further piece costs one more short
  transfer. An address that is not a multiple of 4 costs a few bytes at the start. This is calculated, not measured.
- The protocols in the chip (HTTP, MQTT) read the same pieces through `s->rx`.

### How many packets

**Read from the firmware's code, not measured:** its pool has 50 packets of 1976 bytes, 99 KB; 34 of them were free in an
idle moment, and it posts up to 29 to the radio. What is open:

1. How many can be held until Wi-Fi loses frames or gets slow, and if sending takes packets from the same pool.
2. What is left when the firmware's own budget shrinks. Packets that we hold and packets that are saved there are the
   same memory, so **this must be one budget**. 24 packets that are lent replace 64 KB of rings and 18 KB of lwIP's pool.

`TIP_PACKETS` is the limit, whatever the answer is. If nothing can be lent, the packets are copied into a pool of our own,
and the last line of the table above holds.

### TLS

A record is decrypted in its packets, as `tls_record.c` does now. Nobody may use the text before the tag at its end was
right. The Pico can be given it early, as today. But a protocol in the chip needs the whole record, and one of 16 KB
takes 12 packets. So with TLS and MQTT or HTTP in the chip, `TIP_WINDOW` and the **guaranteed share** of such a
connection must be 13 packets. With less, two connections could wait for each other for ever.

## Sending: the chip keeps the data

Bytes have to stay until they are acknowledged. The Pico cannot keep them for the chip: the chip cannot read the Pico's
RAM, and a program that calculates for a second would stop retransmissions. So they stay in the chip, in blocks of 512
bytes from one pool. The blocks of a socket are a chain; a segment is cut from it and copied into a frame of the firmware,
with its checksum, each time it is sent.

- The chip grants blocks, and the Pico writes straight into them: one address and length each, as for reading.
- A message that must be complete before it can go out (MQTT up to `CYW_NET_TX_BYTES`) asks for all its blocks at once.
  Two sockets that each hold a half and wait for the rest would wait for ever.
- TLS: one record in a block, encrypted in place. The Pico leaves 13 bytes free before the text and 16 after it.

## Who gets how much

`tcpip/pool.c`. Each socket has a share that nobody else can take: 2 packets (1 if there are fewer than 3 for each
socket) and 1 block. Of the rest a socket may have three times as much as stays free: one alone gets 3/4 of it, two get
3/7 each. So

- no connection ever stops because the readers or receivers of others are slow, and there is no deadlock;
- datagrams only get what no connection was promised, at most as many packets as one connection. More are dropped;
- the window we tell is never more than what is free, and **never gets smaller**;
- a connection from which nothing came for a second counts only with its share. If it starts again while the others have
  taken the rest, its data gets lost and is sent again. This is the only case in which a promise is not kept. Without
  this rule, idle connections would hold memory that they do not use.

## What lwIP does today

| | |
|---|---|
| Ethernet, ARP | `tcpip/ip.c`. Only answers to our questions are believed |
| IPv4, ICMP echo | `tcpip/ip.c` |
| UDP, with broadcast and multicast | `tcpip/ip.c` |
| TCP, keepalive | `tcpip/tcp.c` |
| several interfaces | `TIP_NETS`. No forwarding between them, as today |
| DHCP client with renewal | to be written with the integration, above `tip_datagram()`. States of RFC 2131 without DHCPINFORM; the address is checked by ARP |
| DNS | to be written: A records, several questions at once, random ports and numbers |
| IGMP | to be written: reports for the groups of mDNS and of `IP_ADD_MEMBERSHIP`. Version 2 only |
| SNTP | stays in `chip/clock.c`, which only needs UDP |
| IP fragments | dropped, as today. Nothing here sends datagrams above 1472 bytes |
| ICMP errors, both ways | dropped. A connection that is refused by a router ends after 18 s and not at once |
| IP options | skipped when received, never sent |
| IPv6, PPP, SNMP, raw sockets, threads | not in today's build either |

## TCP: where it differs from the RFCs

It follows RFC 9293 with 5681 and 6582 (congestion), 3042 and 5827 (few segments on their way), 6298 (timer), 6528
(first sequence numbers), 5961 (forged segments) and 6093 (urgent data). On purpose different:

| | why |
|---|---|
| The timer waits for the round trip + at least 200 ms, not at least 1 s | Wi-Fi loses single frames; see "Waiting for an acknowledgement" in DESIGN.md |
| After a lost SYN the timer does not start with 3 s, and the first flight is not one segment | the same |
| The last segment is sent once more after about two round trips, before the timer, and that does not count as congestion | like RFC 8985, 7.2. A lost last segment shows no gap to the other side |
| Retransmission after one or two repeated ACKs when at most 4 segments are on their way. That is one less than in RFC 5827 | there cannot be three. Reordering can cause a needless segment |
| The congestion window is never halved below the first flight of a new connection (RFC 3390) | a new connection could send as much at once |
| `connect()` gives up after 18 s, not 3 minutes | as before |
| A connection ends after 100 s without progress. Window probes are at most 10 s apart | 100 s is the least that is allowed |
| ACKs wait for at most 40 ms | 500 ms are allowed; small windows need them soon |
| Data in a SYN is ignored, and comes again | nobody sends it without TCP Fast Open |
| The ACK in a segment that is completely old is still used, if it is at most 64 KB old and the ACK is valid | RFC 9293 drops it. See the last error below |
| A segment without data right behind the window is taken | its ACK counts; it comes from a peer that has filled the window |
| Our FIN does not go into a closed window at once, but as its first probe | a full receiver cannot take it |
| No SACK, window scale or time stamps | windows are below 64 KB; they would cost 12 bytes of each segment, and code |
| One answer in 500 ms to segments that could be forged | RFC 5961 leaves the number open |
| TIME-WAIT is 60 s, in a table of 12 places with 32 bytes. When it is full, the oldest goes | it holds no socket and no buffer. An old segment for such a connection is then answered with a reset |
| The same table has connections after `close()` whose other side has not ended. Data for them gets a reset | nobody would read it |
| 4 requests for connections are remembered. The next ones get SYN cookies (RFC 4987), valid for 16 to 32 s | a flood takes no memory. If our answer or the last ACK gets lost there is no second answer: a client that waits for the server to speak first can then believe that it is connected |
| For 32 s after the last cookie, unknown ACKs to a listening port get no reset | the first data segment can be lost, and the next one must not end the connection |
| No path MTU discovery | segments have at most 1460 bytes, and routers may cut them: DF is not set |
| The connections stay when the address goes away for a while, and end when another one comes | a short loss of Wi-Fi or DHCP should not end them |

The tests have found these errors, among others: a cookie without the sequence number of the other side took
a later segment for the first one, so that data was missing without a sign; a late copy of a first segment opened a
connection again that was over; the window became smaller after a FIN; and when the timers of both sides had run out, each
ignored the ACKs of the other because they came in segments with old numbers, until the connection ended after 100 s.
That was 1 of 3990 random connections, so there can be more such cases.

## Measured on the PC

Code for Cortex-M3 with -Os, in bytes:

| | lwIP | own |
|---|---:|---:|
| TCP | 13170 | 5548 |
| ARP, IP, ICMP, UDP, checksums, interfaces | 5454 | 2704 |
| memory, packets, timers | 2968 | 1192 |
| together | 21592 | 9444 |
| DHCP and DNS | 5946 | not written |

Transfers of 1 MB through a simulated network: 20 Mbit/s, 5 ms each way, ACKs and data lost alike. KB/s, the middle of 12
runs, and the longest pause of all runs. The other side is lwIP with the buffers of a PC.

| | 0 % | 1 % | 5 % |
|---|---|---|---|
| sending: lwIP today, 4 KB for each socket | 265 | 137, 1.4 s | 39, 2.1 s |
| lwIP with 8 KB for each socket, 64 KB in all | **719** | **596**, 3.5 s | 100, 4.4 s |
| own, 12 KB for all | 515 | 440, **0.2 s** | **204**, **1.5 s** |
| receiving: lwIP today, 8 KB for each socket | 592 | 424, 2.7 s | 34, 8.7 s |
| own, at most 6 packets each | 760 | 664, 2.7 s | 60, 7.4 s |

lwIP with 8 KB for each socket sends faster than we do up to 1 %: one connection gets about 6.5 KB of our 12 KB, as the
others keep their shares. More blocks change that. When we receive, the pauses are those of the other side's timer. These
numbers compare the two; they do not tell what the radio and the bus allow.

## Tests

`python tests/tcpip_native.py`, half a minute on a Mac with nothing else to do, with AddressSanitizer and UndefinedBehaviorSanitizer:

- `tcpip/states.c`: every state with every kind of segment, at sequence numbers around 2^32 too; each of the rules above;
  no memory; a flood of 20000 requests; damaged headers.
- `tcpip/sim.c`: two sides and a network between them with loss, doubles, reordering, damage and delay. Every byte is
  compared, no window may get smaller, and nothing may be left afterwards. Against itself and against lwIP, with 250
  random settings, each single segment lost, thousands of connections, and readers that stand still.
- `tcpip/fuzz.c`: random segments with numbers close to the right ones, random calls, and no frames to send at times.
  `tcpip/invariants.h` is checked after each.

`--long MINUTES` goes on with new random cases and prints the ones that fail.

## Next

1. Measure on a board how many of the firmware's packets can be held, and the time of short reads and writes.
2. DHCP, DNS and IGMP, with the tests of the access point's server as the other side.
3. Replace lwIP in `chip/net.c`, then the rings in `socket.c`, each with `tests/net.py` on both boards.
4. TLS and the protocols on pieces and blocks.
