# One tight program in the chip: design

The overview of it without the vendor firmware is [own-firmware.md](own-firmware.md).

State: built with `CYW_NET_TIGHT`, with sockets, HTTP and TLS; without that option the chip still runs lwIP as
[protocols.md](protocols.md) says.
Received TLS records can have all 16 KB with `CYW_NET_BARE`, and 4096 bytes of text with the vendor firmware: a larger one ends the
connection with EMSGSIZE, as `tip_expect()` cannot lend packets of the radio. **Measured** numbers are marked so, all others are
calculated or estimated.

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
| packets that may wait, lent by the firmware | 12 | 16 | 16 | 16 |
| after, if they were copies of our own (1.5 KB each) | 54 | 65 | 75 | about 134 |

TLS + HTTP + MQTT: 189 KB less rings (24), lwIP's packets (18), heap and tables (12), code (15) and MQTT's buffer for a
whole record (16), plus blocks (6) and state (2). It is the roughest of these numbers.

One connection takes 136 bytes of state (lwIP: 164, and more for each segment), and packets and blocks only
while there is data in them. An idle one has none.

## Receiving: the data stays in its packet

- The firmware gives us a packet. The interrupt only puts its address in a queue. The main loop calls `tip_input()`, and
  the packet stays where it is until the Pico has its data. Its description (`tip_piece_t`, 20 bytes) lies over the
  headers that are not needed any more, so waiting data takes no other memory.
- Each packet is filled up to 1460 bytes before the next one begins: a small segment is copied behind the data of the last
  packet, and if it does not fit, its first part. So a window of 6 x 1460 bytes needs 6 packets, whatever the size of the
  segments. Else the window says that there is room, each segment is thrown away until somebody reads, and the other side
  waits longer after each try.
- Where the memory of a **lent packet** ends is not known, and there can be more frames behind it. So a segment that is not full is
  copied into a block of ours, up to 6 for all sockets, and the next ones fill that.
- Small datagrams share a packet too. Each has its own description in front of its data, as it has to keep its borders.
- Segments after a gap are kept, and small ones that follow each other share a packet. They are within the window that the
  connection was promised, and take at most as many packets as its largest window, however small they are. So they cost nothing extra.
  When the missing segment comes and there is no packet left for it, the latest one of them goes.

### How the Pico reads it

Each piece is one range of memory: an address and a length fit into one word, 19 and 11 bits. Each socket has a short
list of them in the status, and the Pico reads the list only when the status says that there is data.

- Order, as in `publish()` today: first the pieces, then the count that makes them valid. The Pico reads in the other
  order. It tells how much it has read in one counter, and only then the chip frees packets. So none is freed while it is read.
- Cost, measured on a Pico W: 4 bytes take 56 us to read and 51 to write, 1460 bytes 780 and 685. So each transfer costs
  about 53 us and 0.5 us for a byte, and data in packets of 1460 bytes takes 7 % longer than in one piece. Small pieces
  are expensive: another reason for small segments to share a packet.
- The protocols in the chip (HTTP, MQTT) read the same pieces through `s->rx`.

### How many packets

The firmware is used as it is. Lending needs **no change inside of it**: our hook for received packets, which is there
today, does not free the packet at once, and later calls the firmware's own function for that, with interrupts off.

Its pool has 50 packets of 1920 bytes. It keeps 4 back and wants 16 posted for the radio, so the edge is at
50 - 4 - 16 = 30. **Measured** on a Pico W with today's program, changed to keep K received packets for ever, while
`tests/net.py bulk` sent 1 MB in each of 7 ways. One run each, so small differences are only chance:

| kept | sending KB/s | receiving KB/s | both at once | free in the pool afterwards |
|---:|---:|---:|---:|---:|
| 0 | 137 to 231 | 208 to 408 | 369 | 18 |
| 10 | 168 to 240 | 341 to 360 | 371 | 8 |
| 20 | 234 to 240 | 313 to 422 | 409 | 4 |
| 26 | 171 to 242 | 344 to 369 | 361 | 4 |
| 30 | **nothing arrives any more** | | | 4 |

So the limit must be impossible to reach, not only unlikely. **One counter** in the interrupt has all packets that we
have, waiting in the queue or kept by a socket. At `KEPT` = 20 the next one is given back at once, as if it was lost on
the air. Sockets keep at most `TIP_LENT` = 16 of them, so at least 4 are always there for ACKs. Both are checked when
the program is built. The distance to the edge is 10 packets.

### TLS

A record is decrypted in its packets, as `tls_record.c` does now. Nobody may use the text before the tag at its end was
right. The Pico can be given it early, as today, and has the memory to wait for the tag; then no connection needs more
than the usual share.

A protocol **in the chip** that reads TLS needs the whole record there, and one of 16 KB takes up to 13 packets. Such a
connection needs a window and a **guaranteed share** of 13, or two of them could wait for each other for ever. Of 16
packets that leaves 3 for all others: one such connection and at most 3 more sockets, checked when the program is built.
Two such connections do not fit. So with TLS the protocols are better on the Pico. `pool.c` has the same share for all
sockets now; a share for each comes with this case, if it is wanted.

## One pool for everything that waits

Received packets and data to send lie in blocks of **one** pool in `firmware/ip/pool.c`, TCP and UDP alike.

**A block has 1600 bytes**: one whole frame, with what the radio puts in front of it, and its 1460 bytes of data. For
sending, one can be cut into three parts of 528 bytes, 512 of them for data. Who wants to send more than a part gets a whole
block, with room for one segment: one transfer on the bus and not three, which saves about 100 of 850 us (calculated from the
measured 53 us for each). A message of one byte takes a part, not 1600 bytes. A block with one used part is not free. So
only whole free blocks and free parts count, and nothing depends on how they are spread.

With the vendor firmware (`TIP_LENT`) full segments stay in its packets, and our blocks are for short ones and for data to send.
That is the whole difference, and it is in `pool.c`.

`CYW_NET_BLOCKS` is the number of blocks: 32 with `CYW_NET_BARE`, 14 with the vendor firmware. The build fails if there are
fewer than what is guaranteed and one more. 8 sockets:

| | radio | to receive | to send | rest | all | KB |
|---|---:|---:|---:|---:|---:|---:|
| `CYW_NET_BARE` | 4 | 16 | 3 | 9 | 32 | 50 |
| the least that is useful | 4 | 8 | 3 | 9 | 24 | 37.5 |
| vendor firmware | | its packets | 3 | 11 | 14 | 21.9 |

The radio takes blocks in its interrupt with `tip_block_take()`. Sockets never have more than all but `TIP_RADIO` of them, so
it always finds one while it holds fewer. It may hold more while they are free.

**A ping** of somebody else is answered in the frame it came in, and needs no block: with `CYW_NET_BARE` that is changed and copied into the
memory of the radio, with the vendor firmware into a packet to send. If there is no place for it,
it waits in its frame, as nobody sends it again: up to 200 ms, 10 of them at most, and only in memory that no window was promised.
The same goes for answers of ARP.
A ping of our own, for `cyw_ping()`, is one frame from `tip_echo_ask()`: [own-firmware.md](own-firmware.md#pings-of-our-own).

### Records that have to be complete

Nobody may read a TLS record of up to 16 KB before its tag at the end was right. So all of it waits in blocks, and two
connections that each hold a half would wait for each other for ever. `tip_expect()` in `pool.c` prevents that, with
`CYW_NET_BARE` only. `tls_tight.c` asks for the rest of a record when its header is there and the Pico has read everything before
it. On a board four connections at once have run with one kept set (`tests/tls.py four`). Two and four that compete for the blocks, four
that each have a set, and what follows from it below, are tested on the PC (`tests/tcpip/pool.c`, `tests/tls_pieces.c`).

- **`TIP_RECORD` blocks are always kept for a record**: 13, as a record in full segments needs 12, and the first may have only
  a byte of it. They are not lent for a window in the meantime, because a window is never taken back.
- **As many such sets as the memory has room for**, `tip_records()`: one, and one more for every 26 blocks that the pool has
  beyond the fewest it can work with, up to one for each socket. That many connections never wait for the memory of each
  other, whatever their programs do. The number is not a setting: it follows from the blocks. Only every second block
  goes to these sets, as what they keep is missing in the windows: a virtual board with 56 blocks that kept two sets
  had 4 blocks left to share instead of 17, and four connections with 60 KB each way took 15 s instead of 0.9 s. More
  records at once than there are sets take from the rest, and then the next points are about them.
- **All or nothing, first come first served.** `tip_expect()` is asked in each round until it is true. Only then the window grows
  to the end of the record. It may only be asked when everything before the record was read: to save
  blocks it moves what is there, and the Pico may still have addresses of text that it was given.
- The blocks of a record count apart from the share of the socket, so what comes after it is held as always. Its last
  block counts for both, as it may have the beginning of the next record and stay longer.
- **Short segments** fill each block before another one is begun, also when a gap is filled. Else 16 KB in segments of
  500 bytes would take 33 blocks. Segments after a gap that are in the way of the missing one are dropped, as always.
- **Who is too slow.** `tip_stalls()`: the record is not complete, somebody else waits, and since then no new byte has come for 5 s, or
  20 s are over. Then the connection has to end, with ETIMEDOUT. Repeated bytes that were refused do not count.
- **Who does not read.** `tip_starves()`: all memory for records is with complete ones that the program does not read. A call that waits for
  data of another connection returns ENOBUFS after 5 s of that. The connection stays, and goes on when the others were read.
- A share that looks large enough is not enough: its promise lapses after a second without data. So a record needs no
  reservation only if it is there already.

One pool does **not** save memory with TLS: a record in packets needs 13 x 1600 bytes and not 16 KB. What it gives: no
copy of a record, and memory that is free can be used for whatever is going on. The code for records takes 1 KB.

## Sending: the chip keeps the data

Bytes have to stay until they are acknowledged. The Pico cannot keep them for the chip: the chip cannot read the Pico's
RAM, and a program that calculates for a second would stop retransmissions. So they stay in the chip, in whole blocks
or parts of them. The blocks of a socket are a chain; a segment is cut from it and copied into a frame of the firmware,
with its checksum, each time it is sent.

- The chip grants blocks, and the Pico writes straight into them: one address and length each, as for reading.
- A message that must be complete before it can go out (MQTT up to `CYW_NET_TX_BYTES`) asks for all its blocks at once.
  Two sockets that each hold a half and wait for the rest would wait for ever.
- TLS: the Pico writes whole records of at most one segment, the chip encrypts them in place. Before the text are 5 bytes
  (ChaCha20) or 13 (AES-GCM), whose last two say how long it is, and 16 after it. The bus only writes whole words, and the Pico
  puts back what it has read around its bytes. So no word may be written by both sides at the same time: in the first version
  the length was at the start of a record, and damaged the end of the last one while the chip encrypted it
  (`tests/tls_words.c`). In blocks without TLS only the Pico writes, and the counters have a word each.

## Who gets how much

`firmware/ip/pool.c`. Each socket has a share that nobody else can take: 1 packet (2 if there are at least 3 for each socket)
and one part of a block to send, two with TLS. Of the rest a socket may have three times as much as stays free: one alone gets 3/4 of it, two get
3/7 each. So

- no connection ever stops because the readers or receivers of others are slow, and there is no deadlock;
- datagrams only get what no connection was promised, at most as many packets as one connection. More are dropped;
- the window we tell is never more than what is free, and **never gets smaller**;
- a connection from which nothing came for a second counts only with its share. If it starts again while the others have
  taken the rest, its data gets lost and is sent again. Without this rule, idle connections would hold memory that
  they do not use;
- a new connection is offered 2 packets even if its share is 1. With an offer of one segment, lwIP and others cut their
  segments in half for the whole connection. When everything is full the second one gets lost. These two are the only
  cases in which a promise may not be kept.

## More clients than sockets

A client whose handshake is complete believes that it is connected, and sends its request. If that found no socket it was dropped.
TCP over there sent it again after growing pauses, and each time a newer client could have the free socket: one waited for 60 s
without an answer while 101 that came after it got theirs (measured). So now

- a request for a connection that will have to wait is answered with a **closed window**. The client keeps its data;
- when its handshake is complete it stands in line (`tip_half_t.complete`, no socket, no packets), at most for 60 s, also if it asks again;
- a free socket goes to the **first in line**. The open window in the next ACK tells the client to begin. Nobody
  acknowledges that, so it is told again after 200 ms, 400 ms and so on, 7 times at most, until the client sends its data. This also goes for a
  client that was told a closed window and then did not have to wait, because a socket was free when its handshake was complete;
- **32 clients** have a place. The next one gets a reset at once, so its `connect()` fails and the program over there can decide. If the
  handshake of somebody before it was not complete yet, it is connected first and gets the reset a moment later;
- one computer can have all places, but not keep them from others. When all are taken, a client with another address gets a SYN cookie, and when it
  has answered, a place: that of a client that has not answered yet, or else that of the youngest client of the computer with the most places, as
  long as that one still has more than the newcomer then. A SYN alone pushes nobody out, as it can have any sender. There is no limit for an
  address: behind a router can be many clients;
- a client that loses its place gets a reset. `refused` in the status of the chip counts all
  resets of this kind, also those after 60 s. A Mac can get several: it asks again after
  75 ms without an answer, and 48 ms after a refusal if it had asked for ECN, then without it (measured);
- `accept()` takes connections in the order they got their sockets, not by the number of the socket. Else a client in a high one could wait while
  others came and went in the low ones;
- the Pico reads in the status of the listener how many wait (`lost`), and a server can let others go earlier, as HTTP does.

A connection that the program marked with `spare` goes for the next client 200 ms after its last data, or after 1.5 s if it has not sent
anything yet. Who has sent nothing **goes back to a place in the line**, without a reset (`tip_line_up()`): its request may only be lost, and comes
again later than that. There it is `quiet`: it does not count as waiting, and is the first to go if all 32 places are taken. When its request
comes it gets a free socket at once. If there is none it stands in line like the others, and the packet with the request stays in its place
and is acknowledged, if memory is left over. Otherwise the client would have to send it again, after a longer and longer pause.

`http_crowd` of `tests/net.py`, 20 clients with 8 requests each and our own firmware:

| | runs | requests reset | longest wait |
|---|---|---|---|
| without any of this, on a board | 1 | 5 were never answered | 60 s |
| with the closed window, on a board | 34 | 1 to 7 in 7 runs | 3.3 to 10.9 s |
| it is also told when it opens, on boards | 58 | 1 to 6 in 3 runs | 3.2 to 11.6 s |
| now, on a board, in turns with 18 of those | 18 | 0, and 0 in those 18 | 3.2 to 4.2 s |
| before, virtual board, 8 % of the packets lost | 8 | 8 | 8.2 s |
| now, the same | 20 | 0 | 20.6 s, all others up to 10.0 |

There were two faults of ours. Nobody told a client that its window was open if it got its socket without waiting after all. And a client whose
request got lost was taken for one that wants nothing: after 1.5 s it lost its connection with a reset. The second one also happens without a radio,
on a virtual board with lost packets. Only there the difference is shown: in the hour of the last runs on a board the old code lost nothing either.

## Sleeping

Efficiency goes before the highest speed: fewer wake-ups, frames and bus transfers for the same data. It comes in
this order: the Pico without the vendor firmware, which is built and measured, then the timer of the chip and the Pico with
the vendor firmware, which are plans.

**The chip** sleeps (`cyw_sleep()`, WFI) until there is a reason. Two exist today:

- the interrupt of a packet, which puts it in the queue;
- the Pico, which rings with `cyw_ring()` after moving a counter. That is one more write on the bus. It can be left out
  while the chip is awake: the chip says in its status when it goes to sleep, and looks at the counters once more after that.

The third one is new, in place of a timer that wakes the chip every 10 ms, also when nothing is going on:

- the next timer. `firmware/ip` gets a function `tip_next()`: the earliest time at which `tip_round()` has something to do.
  The candidates are the timer, the waiting ACK, keepalive and the end of each connection, requests, TIME-WAIT, ARP, and
  those of DHCP, DNS and IGMP. One timer interrupt is set for that time, or none. Timers that may be late (ARP, TIME-WAIT,
  keepalive) are rounded up to whole seconds, so that they come together.

As today, interrupts are off between the last look at the queue and WFI, so no reason can slip in between.

**The Pico**, built for `CYW_NET_BARE` in `pico/sockets/signal.c`. Without it a call that waits asks over the bus again and
again: 20 us of pause, then a read of more than 50 us. With it the chip tells the Pico, which sleeps until then (WFE).

- **For the program** `cyw_poll()` stays the call to wait for several sockets, and there are no functions like epoll. One is
  new: `cyw_net_on_ready(f, context)`, for programs that do not want to wait in a call. If `cyw_poll()` with no time to wait
  says 0, `f` is called once, from an interrupt, when that may have changed. It is not called again until the program has used
  `cyw_poll()` once more. In `f` only a flag is set or a task is woken: no call for sockets, as it needs the bus.
- **No event gets lost.** The Pico first writes a new number, `watch`, and looks at the status after that. At the end of each
  round the chip compares what a call can wait for with that of the round before: the status of the sockets, the answer for a
  name, our address, the state of the link, a key made of a password, and a question of TLS. If it has changed, and there is a `watch` that it has not
  answered yet, it signals. So a change before the number is seen by the look of the Pico, and the chip signals one after
  it. If the number comes in the middle of a round both can happen: then the Pico looks once too often.
- **Nor between the look and the sleep.** The sleep is WFE (`cyw_idle_until()` in `pico/bus/cyw_idle.c`). The interrupt of the
  signal sets the event of the processor, which stays set until a WFE takes it. If the signal comes after the look, the WFE
  returns at once, and the call looks again.
- A number that is not answered yet stays valid. So only the first call that waits after a signal writes one.
- **Writable** needs no rule of its own: the chip only lists room that the Pico has asked for with `tx_wanted`.
- **The line.** The chip sets `SDIO_HOST_MAILBOX`, and that makes the data line of the bus high while CS is high. During a
  transfer it carries data. So the interrupt of the pin is off while one runs, and the handler switches it off too. It never
  uses the bus: who waits clears the signal, before writing the next number.
- **Who has the line.** Without the vendor firmware we do, in `pico/bus/cyw_host.c`. With it the driver cyw43-driver has the pin,
  its interrupt and the bus, and it does not clear this signal: the line would stay high, and its interrupt come again and
  again. There the chip has to send a frame on the firmware's own way, which the driver already waits for. That
  is not built; until then calls ask again and again there, and `cyw_net_on_ready()` says EOPNOTSUPP.
- **Time limits** on the Pico still end a wait: it sleeps until the signal or the earliest limit. Two things are periodic.
  Once a second a call that waits asks if the chip still runs (`CHECK_US`), as a chip that has stopped signals nothing. And
  while HTTP or MQTT have connections it looks ten times a second, for their time limits, which end without a change in the
  chip (`net_protocols_due()`). Before, both were a look each 10 ms. A signal that got lost would now show as a wait of a
  second; `wake` of `tests/net.py` looks for that.
- **Joining** waits in the same way, as the chip tells of the link and the address. Before, the Pico asked each 0.5 ms.
- **Making the key** of a password, about a second in the chip, ends with a signal too. Before, the Pico asked each 5 ms.
- **Still not asleep:** the Pico spins while a transfer runs on the bus, and asks one read after the other for the end of a
  call into the chip, which takes the chip one round. A trial that slept during transfers of 256 bytes and more, until the
  interrupt of the DMA, was asleep for 91.5 % of 2 MB against 91.2 %, with four times the wake-ups: not kept.
- **With the vendor firmware** nothing has changed: calls ask again and again, see "Who has the line".

**Measured** on a Pico W with `CYW_NET_BARE` and `CYW_NET_TIGHT`, `tests/net` over USB, before and after on one board:

| | asleep before | wake-ups/s | transfers/s | asleep now | wake-ups/s | transfers/s |
|---|---:|---:|---:|---:|---:|---:|
| joining, 3 to 4 s | 0.0 % | 0 | 5165 | 99.7 % | 13 | 24 |
| `cyw_poll()` of two sockets, 2 s | 97.9 % | 305 | 296 | 99.6 % | 16 | 6 |
| `recv()` with a time limit, 2 s | 98.8 % | 308 | 299 | 99.6 % | 15 | 6 |
| `accept()` with a time limit, 2 s | 97.8 % | 305 | 296 | 99.6 % | 15 | 6 |
| the loop of `tests/net` between two commands | 0.0 % | 0 | 298 | 99.7 % | 14 | 4 |
| 1 MB from the device and 1 MB to it | 89.1 % | 421 | 2828 | 93.7 % | 95 | 1835 |

- The last row changes with the speed that the air allows, 12 s before and 16 s now; see bulk below.
- Of the 14 wake-ups a second that stay, one is the look after the chip. Where the others come from is not looked into:
  pico-sdk's USB and its timer are in the program.
- In 200 waits with a byte sent at a different moment each, none took the second that a lost wake-up would (`wake`), and
  300 of 300 calls of `cyw_net_on_ready()` came to a loop that sleeps.
- Nothing got slower. `latency` twice each on one board, median of a round trip from the PC, before and now: 1 byte 15.2 and
  19.2 ms against 7.8 and 9.8; 64 bytes 17.9 and 18.1 against 17.9 and 7.1; 1460 bytes 28.3 and 22.1 against 26.1 and 12.3.
  The shortest from the device: 4.9 to 7.8 ms before, 4.8 to 8.7 now. `bulk`, seven rows: 158 to 245 KB/s before, 141 to
  350 now, on a channel where two runs of one build differ as much.
- What that saves in mW is not measured: it needs a meter. The datasheet of the RP2040 has no number for a processor that
  sleeps against one that runs.
- For the meter: `python tests/net.py PORT --idle` joins and ends, and the board stays idle in the loop of `tests/net`, asleep
  for 99.7 %. `--idle clocks` also calls `cyw_idle_clocks(0, 0)`. The same with a build from before (04fb115), whose loop
  never sleeps, is the comparison.

The numbers come from `cyw_activity()`, which counts the time in `cyw_idle_until()`, its ends and the transfers; `idle` of
`tests/net.py` prints them.

## What lwIP does today

| | |
|---|---|
| Ethernet, ARP | `firmware/ip/ip.c`. Only answers to our questions are believed |
| IPv4, ICMP echo | `firmware/ip/ip.c` |
| UDP, with broadcast and multicast | `firmware/ip/ip.c` |
| TCP, keepalive | `firmware/ip/tcp.c` |
| several interfaces | `TIP_NETS`. No forwarding between them, as today |
| DHCP client with renewal | `firmware/ip/dhcp.c`, above `tip_datagram()`. States of RFC 2131 without DHCPINFORM; the address is checked by ARP |
| DNS | `firmware/ip/dns.c`: A records, one question for each who asks, random ports and numbers |
| IGMP | not there. Multicast DNS works without it, as its group 224.0.0.251 is passed to everybody (measured, see [protocols.md](protocols.md#multicast-dns)). To be written for `IP_ADD_MEMBERSHIP` with other groups. Version 2 only |
| SNTP | `firmware/ip/time.c`, for TLS and for programs, see [the time of day](own-firmware.md#the-time-of-day) |
| IP fragments | dropped, as today. Nothing here sends datagrams above 1472 bytes |
| ICMP errors, both ways | dropped. A connection that is refused by a router ends after 18 s and not at once |
| IP options | skipped when received, never sent |
| IPv6, PPP, SNMP, raw sockets, threads | not in today's build either |

## TCP: where it differs from the RFCs

It follows RFC 9293 with 5681 and 6582 (congestion), 3042 and 5827 (few segments on their way), 6298 (timer), 6528
(first sequence numbers), 5961 (forged segments) and 6093 (urgent data). On purpose different:

| | why |
|---|---|
| The timer waits for the round trip + at least 200 ms, not at least 1 s | Wi-Fi loses single frames; see "Waiting for an acknowledgement" in [protocols.md](protocols.md) |
| After a lost SYN the timer does not start with 3 s, and the first flight is not one segment | the same |
| After about two round trips without an ACK, before the timer, one segment more goes out: new data if there is any, else the last segment again. It does not count as congestion | RFC 8985, 7.2. A lost last segment shows no gap to the other side |
| One repeated ACK after that is enough to send the first segment again | it was sent a round trip before the other one, so it is not only late |
| Retransmission after one or two repeated ACKs when at most 4 segments are on their way. That is one less than in RFC 5827 | there cannot be three. Reordering can cause a needless segment |
| The congestion window is never halved below the first flight of a new connection (RFC 3390) | a new connection could send as much at once |
| `connect()` gives up after 18 s, not 3 minutes | as before |
| A connection ends after 100 s without progress. Window probes are at most 10 s apart | 100 s is the least that is allowed |
| With TLS the handshake goes out without Nagle's wait. After it the program decides, with `TCP_NODELAY` | the server would wait for the end of our answer until its delayed ACK |
| ACKs wait for at most 40 ms | 500 ms are allowed; small windows need them soon |
| After two full segments the ACK still waits for the program to read, at most 5 ms, if the window has room for two more | so the larger window goes out with it, not in a frame of its own. RFC 9293 asks for an ACK at least for every second full segment, but not at once |
| Data in a SYN is ignored, and comes again | nobody sends it without TCP Fast Open |
| The ACK in a segment that is completely old is still used, if it is at most 64 KB old and the ACK is valid | RFC 9293 drops it. See the last error below |
| A segment without data right behind the window is taken | its ACK counts; it comes from a peer that has filled the window |
| Our FIN does not go into a closed window at once, but as its first probe | a full receiver cannot take it |
| No SACK, window scale or time stamps | windows are below 64 KB; they would cost 12 bytes of each segment, and code |
| One answer in 500 ms to segments that could be forged | RFC 5961 leaves the number open |
| TIME-WAIT is 60 s, in a table of 12 places with 32 bytes. When it is full, the oldest goes | it holds no socket and no buffer. An old segment for such a connection is then answered with a reset |
| The same table has connections after `close()` whose other side has not ended. Data for them gets a reset | nobody would read it |
| 32 requests for connections are remembered, 40 bytes each. The next ones get SYN cookies (RFC 4987), valid for 16 to 32 s, if there is a socket for them, else a reset | a flood takes no memory. If our answer or the last ACK gets lost there is no second answer: a client that waits for the server to speak first can then believe that it is connected |
| For 32 s after the last cookie, unknown ACKs to a listening port get no reset, only those with a cookie that is too old | the first data segment can be lost, and the next one must not end the connection |
| No path MTU discovery | segments have at most 1460 bytes, and routers may cut them: DF is not set |
| The connections stay when the address goes away for a while, and end when another one comes | a short loss of Wi-Fi or DHCP should not end them |

The tests have found these errors, among others: a cookie without the sequence number of the other side took
a later segment for the first one, so that data was missing without a sign; a late copy of a first segment opened a
connection again that was over; the window became smaller after a FIN; and when the timers of both sides had run out, each
ignored the ACKs of the other because they came in segments with old numbers, until the connection ended after 100 s;
and a window that was rounded up to a whole packet with each ACK, so small segments pushed it ahead without end.
That was 1 of 3990 random connections, so there can be more such cases.

## Measured on the PC

Code for Cortex-M3 with -Os, in bytes:

| | lwIP | own |
|---|---:|---:|
| TCP | 13170 | 5536 |
| ARP, IP, ICMP, UDP, checksums, interfaces | 5454 | 2704 |
| memory, packets, timers | 2968 | 1180 |
| together | 21592 | 9420 |
| DHCP and DNS | 5946 | 2404 |

**Transfers of 1 MB** through a simulated network: 20 Mbit/s, 5 ms each way, data and ACKs lost alike. The other side is
lwIP with the buffers of a PC. 16 runs each: KB/s and the longest pause are the middle of them (in brackets the longest
of all), the rest is the mean for 1 MB. "Needless" are segments of which the other side had all bytes already, or would
get them from a packet that was on its way.

| sending | loss | KB/s | longest pause, ms | data segments | needless | frames, both sides |
|---|---:|---:|---:|---:|---:|---:|
| lwIP today, 4 KB for each socket | 0 | 265 | 21 (21) | 721 | 0 | 1098 |
| lwIP, 8 KB for each, 64 KB in all | 0 | 719 | 21 (21) | 733 | 0 | 1108 |
| **own, 12 KB for all** | 0 | 515 | 21 (21) | 685 | 0 | 1035 |
| own, 24 KB for all | 0 | 1241 | 21 (21) | 685 | 0 | 1035 |
| lwIP today | 1 % | 132 | 611 (1434) | 730 | 0.8 | 1116 |
| lwIP, 8 KB | 1 % | 626 | 82 (3456) | 738 | 0.2 | 1132 |
| **own, 12 KB** | 1 % | 426 | 62 (233) | 694 | 0.4 | 1058 |
| own, 24 KB | 1 % | 814 | 30 (207) | 693 | 0 | 1075 |
| lwIP today | 5 % | 38 | 1784 (2395) | 770 | 6.8 | 1194 |
| lwIP, 8 KB | 5 % | 96 | 1202 (4424) | 759 | 6.2 | 1202 |
| **own, 12 KB** | 5 % | 183 | 450 (1487) | 730 | 5.1 | 1138 |
| own, 24 KB | 5 % | 262 | 261 (1021) | 725 | 3.9 | 1166 |

| receiving | loss | KB/s | longest pause, ms | ACKs without data | frames, both sides |
|---|---:|---:|---:|---:|---:|
| lwIP today, 8 KB for each socket | 0 | 592 | 10 (10) | 458 | 1152 |
| **own, at most 6 packets each** | 0 | 760 | 10 (10) | 343 | 1036 |
| lwIP today | 1 % | 224 | 1298 (4213) | 468 | 1170 |
| **own** | 1 % | 653 | 40 (2740) | 360 | 1060 |
| lwIP today | 5 % | 34 | 3011 (8652) | 501 | 1238 |
| **own** | 5 % | 51 | 2684 (7385) | 417 | 1152 |

- **Less on the air.** For the same MB we send and cause 5 to 6 % fewer frames than lwIP today, and 7 to 10 % fewer when we
  receive: one ACK for two segments, and no segments that are only partly full. The bytes differ by about 1 %.
- After two round trips new data goes out rather than the last segment again. Without that it was 12.9 needless segments
  for each MB at 5 % loss. With only 4 KB for a connection there are still 11.5.
- **The speed without loss is that of the window, counted in whole segments.** With the same 4 KB for one connection both
  sides are alike (258 and 265 KB/s). With the same 8 KB we send 549 and lwIP 719: 5 full segments fit, and the other side
  waits with the ACK for every odd one. lwIP fills the rest with a sixth, small one and so needs 7 % more segments. With
  9 KB, room for 6 full ones, we send 735. Then one connection got 6.5 KB in 13 small blocks; now there are whole ones.
- When we receive with loss, the pauses are those of the other side's timer.

These numbers compare the two; they do not tell what the radio and the bus allow. None of them is from a board.

## Measured on a board: echo

1 MB, the other side is a Mac on the same Wi-Fi, three runs of each in alternation on one board. In an echo it goes both ways at once. The channel was
busy with other networks, so only numbers of the same table can be compared. Frames are those of TCP, out and in:

| | own firmware and TCP, KB/s | frames | vendor firmware and lwIP, KB/s | frames |
|---|---|---|---|---|
| the PC sends | 216, 174, 191 | 370 + 740 | 73, 68, 70 | 770 + 790 |
| the board sends | 277, 275, 263 | 730 + 350 | 147, 144, 125 | 775 + 370 |
| echo | 102, 114, 51 | 960 + 1020 | 76, 92, 89 | 1580 + 1130 |
| TLS, the PC sends | 139, 141, 119 | 280 + 740 | 131, 176, 172 | 1030 + 730 |
| TLS, the board sends | 139, 136, 179 | 750 + 400 | 94, 83, 105 | 1300 + 750 |
| TLS, echo | 87, 88, 87 | 930 + 970 | 80, 59, 73 | 2050 + 1760 |

- **A plain echo waits for the round trip.** Nearly all the time our data is on its way and not acknowledged: 15 to 150 ms on this channel, with what the
  Mac waits before its ACK. No more than 6 packets are on their way in each direction. More would need memory, and save no frame.
- **With TLS the CPU is the limit**: these runs are with AES-GCM, and the chip worked on records for 8.9 of 12 s. Since then it has become less, see below.
- The PC sent nothing again in most runs. In the one with 51 KB/s it did so 24 times, each after a pause of its timer: frames that our radio did not
  get. Of ours none was lost.

What 1 MB costs with our own firmware, measured later in the program of the chip: two or more runs each, in turn on one board, before and after the
fixes of the receiver (damaged frames, frames that break off, long frames at 6 to 12 Mb/s). Air is the time of all tries with their acknowledgements,
and for what comes in also RTS and CTS, calculated from the length and the rate of each frame. Nearly all data went at 24 Mb/s. The vendor firmware
tells neither tries nor rates, so there is no such number for it.

| | KB/s, before | now | TCP frames out + in, now | tries, now | air out + in, ms, before | now | CPU for records and TCP, ms, now |
|---|---|---|---|---|---|---|---|
| the PC sends | 235, 257 | 862, 737 | 370 + 730 | 460 | 50 + 680 | 40 + 430 | 60 |
| the board sends | 258, 380 | 727, 807 | 730 + 340 | 860 | 580 + 200 | 510 + 40 | 110 |
| echo | 219, 112 | 373, 334 | 930 + 1160 | 1170 | 590 + 870 | 570 + 480 | 160 |
| ChaCha20, echo | 170 to 206 | 294, 264 | 960 + 1030 to 1250 | 1160 | 600 to 730 + 860 | 550 + 480 | 2500 |
| AES-GCM, echo | 84 to 129 | 154, 154 | 890 + 1540 to 1680 | 1130 | 650 + 880 | 580 + 540 | 5700 |

- **The access point asks less often.** An RTS came before up to two thirds of its frames, 270 to 820 for 1 MB and most at 1 Mb/s, 0.55 ms each with our
  answer: a third to a half of the air for what came in, and four fifths when the board only sent. Now it is 10 to 100, 0.1 ms each. It likely asked because
  it had lost so many frames to us.
- The PC sent at most 4 packets again for 1 MB, before and now, but for one run with 7.
- This was a good hour of the channel. Other runs of the same program took longer, see [own-firmware.md](own-firmware.md).
- With AES-GCM the echo now brings more frames: the test writes 1000 bytes at a time, and a Mac that keeps up answers each record with a frame.
- **Small records** made the echo with ChaCha20 slower than with AES-GCM, 61 to 139 KB/s, and it took 2400 frames from the PC in place of 970. A program that
  sends 1000 bytes without waiting got 512 of room, the rest it still wanted fitted into the next 512, and so on: each was a record of its own, and the PC
  answered each with one. Now a TLS connection with data on its way gets whole packets, others a part as before.

## Tests

`python tests/tcpip_native.py`, half a minute on a Mac with nothing else to do, with AddressSanitizer and UndefinedBehaviorSanitizer:

- `tests/tcpip/states.c`: every state with every kind of segment, at sequence numbers around 2^32 too; each of the rules above;
  no memory; a flood of 20000 requests; damaged headers.
- `tests/tcpip/sim.c`: two sides and a network between them with loss, doubles, reordering, damage and delay. Every byte is
  compared, no window may get smaller, and nothing may be left afterwards. Against itself and against lwIP, with 250
  random settings, each single segment lost, thousands of connections, and readers that stand still.
- `tests/tcpip/fuzz.c`: random segments with numbers close to the right ones, random calls, and no frames to send at times.
  `tests/tcpip/invariants.h` is checked after each.

`--long MINUTES` goes on with new random cases and prints the ones that fail.

## Next

1. `KEEP_FREE` in `pico/bus/cyw_wifi.c` leaves 56 KB of the heap to the firmware. Measured: 245 KB are free without
   a program, transfers take at most 7 to 9 KB, an open access point 6 to 9 KB. So perhaps 30 KB more could be used. That
   needs measurements with access point and stations, TLS, Bluetooth and long runs first.
2. TLS records of 16 KB with the vendor firmware.
3. IGMP, for groups other than that of multicast DNS, which runs without it.
4. Take the place of lwIP in the normal build, once it has run long enough on boards against many other sides.
