# Our own firmware: design

The Wi-Fi chip of the Pico W (CYW43439) with a program of our own in place of the vendor's firmware: radio, Wi-Fi, TCP/IP and
TLS, built with `-DCYW_NET_BARE=ON -DCYW_NET_TIGHT=ON`. This page is the overview and says how the parts fit together.

**Keep this page true.** Whoever changes the design, or moves a line of the [state](#state), changes this page in the same
commit. "Measured" means on a board, "PC" in a test on a computer, "planned" that it is not built.

Details are in
[tcpip.md](tcpip.md) (TCP/IP and the pool),
[net-without-firmware.md](net-without-firmware.md) (the study it began with: measurements, what is missing, security),
[registers.md](registers.md) (the hardware), [stock-gaps.md](stock-gaps.md) (where the vendor firmware is still ahead, and what to do about it) and
[protocols.md](protocols.md) (protocols above the sockets).

## Goal

**We decide about each packet, from the air to the program.** Where it is stored, when it is sent, who waits for whom. Then

- a packet is not copied by a CPU on its way, and lies in one place until the program has read it;
- there is little on the air: few repeats, few acknowledgements, full segments;
- both CPUs can sleep when nothing happens;
- programs run smoothly: nobody waits for the radio.

Efficiency goes before top speed, but it must not become slower than the version with the vendor firmware.

It is one program for one chip, not a set of layers for reuse: what makes it smaller or saves a copy may cross a border.

**It is an experiment and not for products.** Nobody but us keeps the limits for the radio, see [Radio limits](#radio-limits).

## Overview

```
 PICO (RP2040)                                                                                flash: the chip's program
+---------------------------------------------------------------------------------------------+  (packed), settings, roots
|  your program                                                                               |
|      |  socket(), connect(), send(), recv(), poll()  - POSIX-like                           |
|  +---------------------+  +-----------+  +-----------+                                      |
|  | sockets             |  | HTTP      |  | MQTT      |   small buffers for headers only     |
|  | (bookkeeping only,  |  | client,   |  | client    |                                      |
|  |  no packet memory)  |  | server    |  |           |                                      |
|  +---------------------+  +-----------+  +-----------+                                      |
|  bus driver: reads and writes the RAM of the chip                                           |
+---------------------------------------------------------------------------------------------+
        |  ^                     3 wires: clock, data, select                       ^
        |  |  data: straight out of and into the pool blocks                        | "look, something changed":
        |  |  control: lists of block addresses, counters with one writer each      | the data wire, while the bus
        v  |                                                                        | rests, wakes the Pico
+---------------------------------------------------------------------------------------------+
| WI-FI CHIP (CYW43439), Cortex-M3, about 505 KB of RAM, our program only                     |
|                                                                                             |
|  main loop                                                                                  |
|  +----------------+ +-------------------------+ +-------------------+ +------------------+  |
|  | sockets' state | | TLS: handshake, keys,   | | TCP, UDP, ARP,    | | Wi-Fi: search,   |  |
|  | for the Pico,  | | records, certificates   | | DHCP, DNS, ping   | | join, keys,      |  |
|  | keepalive      | |                         | | answered here     | | access point     |  |
|  +----------------+ +-------------------------+ +-------------------+ +------------------+  |
|  +----------------+                                                                         |
|  | Bluetooth LE   |              ONE POOL of blocks with 1600 bytes                         |
|  | host, pairing  |        received packets and data to send, for everybody                 |
|  +----------------+                                                                         |
|        |                                                                                    |
|        |          interrupt, each 10 us: take frames, acknowledge, send, sleep (doze)       |
|        |          ------------------------------------------------------------------------  |
|        |          hardware: DMA into the blocks | AES on the way | checksums | radio        |
|        |          ROM of the chip: radio functions, AES, SHA-1                              |
+--------|------------------------------------------------------------------------------------+
         | rings in the chip's RAM                                     | one antenna: Wi-Fi has it
         v                                                             | while its receiver is on,
+--------------------------------+                                     | Bluetooth the rest of the time
| Bluetooth processor, same chip |-------------------------------------+
| (the vendor's controller)      |
+--------------------------------+
```

| part | where | files |
|---|---|---|
| radio: start, channel, power | chip | `firmware/radio/cyw_radio.c`, calls functions in the ROM of the chip |
| frames: receive, acknowledge, send, repeat | chip, interrupt | `firmware/radio/wmac.c`, `firmware/radio` |
| DMA for received frames, AES of the MAC | chip | `firmware/radio/cyw_rx.c`, `firmware/radio/cyw_ccmp.c` |
| search, join, come back, keys | chip, main loop | `firmware/wifi/join.c`, `wpa.c`, `ccmp.c`, `tkip.c` |
| WPA3: proof of the password, protected management frames | chip, main loop, the curve beside it | `firmware/wifi/sae_join.c`, `sae.c`, `protect.c`, `query.c` |
| our own access point, with `CYW_NET_AP` | chip, main loop | `firmware/wifi/ap.c`, `wpa_ap.c`; `firmware/radio/queue.c` for stations that sleep; its DHCP and DNS servers in `addons/ap` |
| between frames and TCP/IP | chip | `firmware/wifi/link.c` |
| ARP, IP, ping, UDP, TCP, DHCP, DNS, the pool | chip, main loop | `firmware/ip` |
| sockets, TLS, what the Pico sees | chip, main loop | `firmware/sockets/tight.c`, `tls_tight.c`, `tls_work.c` |
| Bluetooth LE: BTstack, GATT server, pairing | chip, main loop | `addons/bluetooth/chip`, with `-DCYW_NET_BLUETOOTH=ON`; the controller is the vendor's, on its own CPU |
| the calls for programs, HTTP, MQTT | Pico | `pico/sockets/socket.c`, `http`, `mqtt` |
| the bus | Pico | `pico/bus/cyw_host.c` |

No code of the vendor is loaded for the Wi-Fi CPU, and no microcode for the small processor in the MAC (PSM). What stays is the
ROM of the chip, whose functions for radio, AES and SHA-1 we call, and the vendor's tables for tuning and power in
`firmware/radio/vendor_tables.h` (numbers only, made by `tools/vendor_tables.py`).

## Start

1. The Pico switches the chip on, writes the program over the bus into its RAM and starts the CPU (`pico/bus/cyw_host.c`).
2. `radio_start()` starts radio, DMA and the interrupt. The address is made of the board's ID.
3. The Pico passes the name and the password of the network. From here on the chip is alone: it searches channels 1 to 13 by listening
   only, joins the strongest access point of that name, one with WPA3 before all others, makes the keys, asks DHCP for an address, and comes back into the
   network after a loss. The Pico only reads what became of it.

## Two levels

| | does | rules |
|---|---|---|
| **interrupt**, each 10 us | `mac_poll()`: takes frames, acknowledges them, sends | never waits for the main loop. Is there memory for a frame? Else it is not acknowledged, and comes again |
| **main loop** | everything else: opening frames, TCP/IP, TLS, joining | may take long. A round took up to 270 ms with TLS, and the radio goes on meanwhile |

The time limit comes from Wi-Fi: an acknowledgement must begin 10 us after the end of a frame. The CPU prepares it while the
frame is still on air. A look does not wait for a frame: it reads what has come, works out when the head or the end is due, and returns. Only
for the last 20 us it stays. So the main loop goes on while a frame is on air, and the longest time between two looks is 10 to 12 us (measured).

**What needs its checksum from the CPU is answered about 5 us late** (measured). The MAC gives the last 40 or so bytes of a frame at
24 Mb/s only in the 10 us after the signal has gone. Then the CPU knows the checksum 12 us after the end, but the transmitter must be told
within 7. So 4 to 17 % of these answers never got on air, as somebody else had begun. Encrypted frames for us do not wait for it: the MAC has
checked their proof in time.

**RTS is answered without waiting for its checksum.** Too late, our CTS often does not count, and the access point asks again. So the CPU tells the
transmitter as soon as the address of the sender is there, and the MAC begins at the right time by itself. What is not checked then is limited: it
must have the length of an RTS, 20 bytes, both addresses must be right, the access point's and ours, and the time that it reserves at most 13.3 ms.
That is what the longest frame that we take needs at 1 Mb/s, with CTS, acknowledgement and pauses; the CTS repeats that time to everybody around, and
a damaged one could say 33 ms. All others get no answer, also if their checksum is right. `rts_bad` counts the RTS that were answered and damaged. We
do not look whether others have reserved the channel (the standard asks for that before a CTS); that was so before, too, see
[net-without-firmware.md](net-without-firmware.md#reservations-of-others-are-not-why-our-frames-get-lost).

They exchange only addresses of blocks in a queue, and counters with one writer each.

**Long calculations** do not run in the main loop itself but beside it (`firmware/base/side.h`): a handshake of TLS, and the curve for WPA3. Each has a
stack of its own. `side_go()` changes to it, and the calculation calls `side_pause()` after each multiplication on the curve, which changes back
once 5 ms are over. So it needs no steps and no state machine, and the main loop never waits for longer than that. The price is the RAM of
the stack. `side_go()` stops the chip if a calculation has used all of its stack, and `side_end()` erases it, as secrets were on it.

## Receiving

1. The interrupt sees a frame and reads its first 24 bytes. Is it for somebody else, or is there no block? Then it does not care for it.
2. It loads the acknowledgement into the transmitter. The answer to RTS is CTS: an access point on a full channel asks with RTS
   before it sends.
3. **Encrypted and for us:** the block goes into the descriptor of the DMA. The MAC decrypts the frame on its way, and the DMA writes
   it into the block. The MAC tells if it is genuine, and only then the acknowledgement goes out.
   **All others:** the CPU reads the frame word by word and checks it, and the main loop decrypts it. Frames to everybody that are longer
   come by the DMA too. The limit is 500 bytes on air. The MAC has room for 504 there, but if a frame ends within the last 4 it does not write
   them (measured). We took 504 as the limit at first, and frames of 501 to 503 bytes were always thrown away: UDP with 421 to 423 bytes of data.
4. The address of the block goes into the queue. The interrupt is done with it.
5. The main loop checks the number of the packet (none may come twice), turns the Wi-Fi header into an Ethernet header in place, and
   calls `tip_input()`.
6. TCP checks it and hangs the block into the list of its socket. A small segment fills up the block of the one before it, and
   its block is free at once. Headers that are not needed any more make room for its description.
7. The Pico reads the list and then the data straight from the blocks. It moves a counter, and the blocks are free.

So the data of a long frame is written once by the DMA and read once over the bus. A frame that comes again because our
acknowledgement got lost is noticed by its number and dropped.

## Sending

1. The chip grants blocks, and the Pico writes straight into them. They stay until the other side has acknowledged the data.
2. TCP cuts a segment, makes the headers, and `link.c` the Wi-Fi header and the number for the encryption.
3. The frame is copied into one of 8 places in the memory of the transmitter. This copy is needed: the MAC sends only from there, and the
   block must stay for a repeat by TCP. The main loop goes on at once. If all 8 are full, TCP tries again later.
4. The interrupt works the places off: wait until the channel is free and a random time is over, send, wait for the acknowledgement, and
   repeat without one. The MAC encrypts on the way out.
5. The acknowledgement shows in the receiver 42 us after the end of our frame, and at 24 Mb/s only for 7.5 us, while the interrupt looks
   every 10 us. So the last look before it stays until it is there, up to 13 us for each frame. Without that one length of five was never
   seen to be acknowledged at 24 Mb/s (92, 152, 276, 1476 bytes) and went on air five times. `tests/net.py PORT lengths` looks after it.
6. Each try says in its header how long its answer takes, 44 us at 24 Mb/s, so that the others keep quiet for no longer. The answer comes at
   the fastest rate that all must know and that is not above ours: what the beacon says, and if it says nothing about OFDM 6, 12 and 24 Mb/s.
   Ours follow the same rule.
7. A frame is given up after 8 times on air or 0.5 s. The first four are at 24 Mb/s, two at 6, two at 1. Waiting for a free channel is
   not counted as a try.

Each place keeps the key with which it got its number, so new keys cannot be used with an old number.

## New keys

The access point may change the key for our frames at any time, with the same four messages as at the beginning.

- **Our answer goes first.** The third message brings the new key. If the queue is full then, the answer waits, and no data goes
  before it. The new key is for the frames behind it in the queue, so none of them leaves before the answer.
- **The old key still opens frames** until the first one comes with the new one.
- **If our answer gets lost**, the access point repeats the third message with the old key and a higher counter, after about 1 s. We answer
  with the key of the question, also if the answer has to wait, and the new key stays as it is. Until then it cannot read our data, as the standard has it.
- **No number is used twice with a key.** A key that is there already is never set again, so its count never starts again. The tests check
  this for each frame that they see (`tests/join/join.c`).
- **An access point may begin with the old numbers.** The vendor firmware does, if it changes the key while it sends: the first frame has the
  new key and, for example, number 291, the next ones 1, 2, 3. By the rule of the standard, only higher numbers, all of them were old
  for us, for good. So we allow it to start from the beginning once for each key. Its first number must be above the last one of the old key,
  the numbers from there on must span 16 at most, and the one that starts again must be 16 or less and not have been there with this
  key. Each number still counts only once. This is less strict than the standard: somebody who holds back the first frames of a new key
  can make a correct access point look like that, and bring such a frame behind 16 others at most, but not twice. If the vendor firmware ever sends
  more than 16 frames with the old numbers, the rule below joins again.
- **A forged first message changes nothing.** It has no proof, so anybody can send one before we have keys. The third message carries the
  access point's random number itself: if it is another one, the keys are made from it, and they count only if its proof is right.
- **Keys that do not fit.** If frames for us come for 5 s and none opens with the newest key, we join again. Beacons do not show this.
  A stranger in range can force it with two forged short frames 5 s apart. That gives him nothing new: one forged goodbye of the access point does it at once.

## Another access point

A network can have several access points with one name. Moving from one to another is not built yet, only what it stands on:

- **One way to an access point.** `approach()` in `join.c` takes what a beacon said about one (`point_t`: address, channel, rates, interval,
  clock, its offer of ciphers), tunes to it and authenticates, and `ask_to_join()` goes on when it has answered. The first join and every
  later one go this way.
- **Two sets of keys.** Everything that we have with one access point is in a set: in `wpa.c` the key of the network, the keys of the four
  messages and their counters, in `ccmp.c` the keys of the frames with their numbers. There are two sets and one is in use
  (`wpa_select()`, which also tells the MAC its keys). So another access point can be tried with the second set, and if it does not prove
  the password, the first is as it was. The number that the MAC gives a key counts on over both sets.

## Sleep between beacons

The receiver takes nearly all the power while nothing happens, so it is off then. `doze.c` decides when, the interrupt switches it.

0. While no network is wanted the receiver is off all the time.
1. After 100 ms without a packet to or from us, an empty frame tells the access point that we sleep. That counts only when it was
   acknowledged, as the access point keeps our packets only from then on.
2. The receiver goes on 0.5 ms before the time at which beacons usually come, and off after the beacon. Some come late, 2 % by 10 ms or
   more, so it waits for 20 ms. After three beacons missed in a row it stays on, and the
   access point hears that we are awake, as no beacon tells us what waits. We sleep again after the next one that comes at the usual time, or
   when three in a row came at the same other time and none at the usual one: then the access point has changed it. The usual time is that of the
   earliest: none was seen before its time, but 30 to 50 % came later.
3. The beacon says that something waits for us: an empty frame tells that we are awake, and the access point sends it all. Anything that we
   send ourselves says the same.
4. The beacon says that broadcasts follow: the receiver stays on until the last of them, or until the next beacon. On a full channel the first came up to 53 ms after the beacon.

Anybody can send a beacon with the address of our access point, as they have no proof. So their interval is taken once, when we join, and a beacon
with another one does not count. If the access point really changes it, we stay awake until we join again. One that comes too early changes nothing,
and we listen on for the real one. What is left: who sends one less than 0.2 ms before each real beacon, or in its place, can hide from us that
something waits. So 30 s after we last said that we sleep we say that we are awake, for one whole interval, and the access point sends what it has
kept. That is the longest time that such a stranger can hold up a packet, if the access point keeps it for so long. It costs 0.1 of 30 s, so 0.3 to
0.4 % of the receiver-off time (calculated). On a board that is less than what changes from run to run: off for 85, 78 and 87 % of 65 s, and 80, 85
and 88 % without it and the other rules against forged beacons, in turns. And who says in forged beacons that something waits keeps us awake, which
takes power but loses nothing.

The price: a packet that comes first after a pause waits for the next beacon, up to 102 ms. Only the receiver is off. The clocks go on, and
the CPU looks each 10 us as before.

## Access point

With `CYW_NET_AP` the board can open a network of its own, WPA2 with AES or open, for 4 stations. The calls are those of
[cyw_ap.h](../addons/ap/cyw_ap.h), the same as with the vendor firmware. The board is an access point or in a network, not both: the other
call fails with `EBUSY`.

**Who does what.** The MAC does not know that it serves an access point; we know no registers for beacons. The interrupt does what has a time,
the main loop all else:

| | by | |
|---|---|---|
| beacon | interrupt | each 102.4 ms, before everything that waits. Its time, and who has to fetch something, are filled in just before. A frame between two tries goes on after it. It waits for a free channel like everything else: 0.6 ms on average, 33 ms at worst (measured, 423 beacons in 45 s beside other networks) |
| answer, AES of the frames | MAC | as in a network. The interrupt chooses the key by the sender, which it knows before the AES must begin |
| what a station's frame says besides its content | interrupt | that it sleeps or wakes up, that it asks for a frame, and that it is still there |
| which networks there are, login, joining, goodbye | main loop, `ap.c` | the login lets everybody in, and the password comes after it |
| the four messages for the keys | main loop, `wpa_ap.c` | each is sent up to 4 times, 1 s apart. Without the right password there is no second answer, and after 4 s the station is sent away |
| frames from one station to another, and to everybody | main loop, `ap.c` | opened and encrypted again. The program sees only what is for the board, and broadcasts |
| addresses, names | main loop, `addons/ap` | the same servers as with the vendor firmware, `chip/ap_tight.c` connects them with our TCP/IP |

**Stations that sleep.** A station says in any frame that it sleeps from now on. What comes for it then stays, encrypted and finished, in its place
in the memory of the transmitter, and the next beacon says so. It goes out when the station wakes up, or one frame for each time it asks.
Frames to everybody wait, too, while at least one station sleeps, and go out right after the next beacon; what comes after that beacon waits for
the one after it. Who gets the last one of them hears that no more follow. `firmware/radio/queue.c` decides this, without registers, so that
a PC can test it (`tests/queue_native.py`).

**Places.** An access point has 20 of 1600 bytes, not 8: 8 for those that are awake, 8 for those that sleep, at most 4 for one, and 4 for frames to
everybody. What is too much for a sleeper is lost, and TCP sends it again. That memory is used for nothing else, so a station that sleeps takes no block of the
pool and holds up nobody.

**Who vanishes.** A station that was silent for 60 s is asked with an empty frame, whose acknowledgement is enough. After 70 s it is sent away. A frame of
somebody who is not in the network is answered with a goodbye, at most once a second, so a station notices that the board has started again.

**Keys.** Each station has a key and numbers of its own, and there is one key for everybody, made anew when the network is opened. It is not changed
while it is open: who has left could read broadcasts until then, as everybody can who knows the password. The random numbers, the proof of a message and the keys
made of both numbers are the same code as for joining (`wpa_parts.c`).

**Cost.** 9.3 KB of code and 2.8 KB of variables with the DHCP and DNS servers; nothing of it is in the program without `CYW_NET_AP`. The receiver
is always on, as a station may send at any time.

**Not there:** WPA3, the board in a network at the same time, 802.11n, more than one channel, new keys while a station stays, and a list of
countries: the channels are 1 to 11.

## Bluetooth next to Wi-Fi

With `-DCYW_NET_BLUETOOTH=ON` the same program has Bluetooth LE: a GATT server, pairing and bonding, with the calls of
[cyw_bt.h](../addons/bluetooth/cyw_bt.h) as with the vendor firmware.

**Who does what.** The chip has a second CPU for Bluetooth with a ROM of its own. It runs the vendor's controller, which the Pico loads
as a patch of 7 KB over the bus (`pico/bus/cyw_hci.c`); we have no controller of our own. The host, BTstack, runs in the main loop of our
program, after TCP/IP (`bt_loop()` in `firmware/sockets/tight.c`). Both exchange HCI packets in two rings of 4 KB in the memory of our
program (`CYW_HCI_BUFFER`), whose address the Pico writes into `CC_BT_BUFFER` before it starts the controller; with the vendor's Wi-Fi
firmware that one has the rings. Nothing else of the Wi-Fi side is needed. The address is the one of Wi-Fi plus one.

**Who has the antenna.** Both radios share one antenna, and a switch in the Wi-Fi MAC decides (`cyw_radio_antenna()`). The rule is one
line in `listens()` of `wmac.c`: **the antenna goes where the Wi-Fi receiver goes.** While the receiver is on, Wi-Fi has it; while it is
off, Bluetooth has it. So

- no network is wanted (before `cyw_net_join()`, after `cyw_net_leave()`): the receiver is off and Bluetooth has the antenna all the
  time (`mac_rest()`; before, the receiver was on for nothing then);
- joined and quiet: Bluetooth has it between the beacons, 79 to 89 % of the time, see [Sleep between beacons](#sleep-between-beacons).
  Wi-Fi takes it 0.5 ms before a beacon and for everything that it sends or that waits for it;
- while Wi-Fi searches, joins or transfers: Wi-Fi has it all the time. **Wi-Fi never gives way.**

Why so: it needs nothing from the Bluetooth side, it costs Wi-Fi nothing, and Bluetooth LE is made for a partner that is not always there:
an advertisement or a packet of a connection that does not get through comes again.

The switch does not cut Bluetooth off, it makes it weaker: a second board next to it hears our advertisements with -30 dBm when Bluetooth
has the antenna and with -62 dBm when Wi-Fi has it, 32 dB less (measured, 9 connections each, in turns). On one desk that is still enough
for a connection. Across a room it is not (calculated: -70 dBm become -102): there a connection has to live through a transfer on what the
rule leaves it, and the other side ends it when nothing of ours arrives for its time limit. That was not tried: the boards cannot be moved apart.

Measured with two boards next to each other, the second one as the central (`tests/bt_own.py`, at home on channel 11, -47 to -52 dBm):

| | Wi-Fi | Bluetooth |
|---|---|---|
| no network wanted | receiver off 100 % | advertised, found, connected, paired with a passkey, encrypted values both ways |
| joined, quiet, no Bluetooth | receiver off 79 to 89 %, beacons heard 98.7 to 100 % (4 times 20 or 30 s) | |
| joined, quiet, advertising each 100 ms | off 85 to 89 %, beacons 98.1 to 100 % | heard as often as with no network wanted: 32 to 50 reports in 3 s, 34 to 52 then |
| joined, quiet, a connection | off 81 to 87 %, beacons 98.0, 93.5, 98.3 and 99.0 % | all 4 stayed for 20 or 30 s, 200 of 200 values read, median 160 to 165 ms, longest 343 ms |
| 1 MB each way over TCP, in turns without Bluetooth and with a connection (5 each) | from the board 359 to 448 KB/s without, 172 to 423 with; to it 207 to 532 without, 352 to 472 with. Medians 372 and 339, 430 and 421: no difference that is more than the scatter. No frame given up | 5 of 5 connections stayed, 73 of 73 values read while the data ran, longest 490 ms. With the antenna on Wi-Fi, so only because the boards are so near |

What Bluetooth costs the sleep of Wi-Fi: nothing that shows, the receiver is off as long as without it. The one round with 93.5 % of the
beacons is not explained; a connection whose packets fall on a beacon could do that, as our Bluetooth transmitter and the Wi-Fi receiver
are in one chip. How long the Bluetooth radio itself is on is not measured.

The program of `tests/net` with Bluetooth has 196 KB, 82 KB more than without. A round of the main loop took up to 6.1 ms while Bluetooth
started and up to 4.2 ms with a pairing. Not there yet: HomeKit over Bluetooth with our firmware, and classic Bluetooth next to TCP/IP.

**Later, as a proposal: give way to Bluetooth when it needs the air.** The vendor's firmware does that in the microcode of the MAC, which
we do not load. What is known of the signals is in [vendor-firmware-bluetooth.md](vendor-firmware-bluetooth.md#coexistence-with-wi-fi): the
Bluetooth side asks for nothing, the Wi-Fi side looks at what Bluetooth does. Our interrupt could do the same with one read each 10 us
through the window to the Bluetooth core: `BT_RADIO_SLEEP` tells when its radio is awake for an event, `BT_RADIO_MHZ` the channel and
whether it sends. Then the antenna could go to Bluetooth for a connection event, which is short (not measured), while Wi-Fi is awake, when no frame of ours
is on air and the channel of the event is near. The cost: frames for us in that time are lost and come again, so it needs the count of
those, and whether reads of these registers from the Wi-Fi CPU are safe while the controller runs has to be measured first (the notes in
[registers.md](registers.md) say they can hang the bus while the block is off). Worth it only when a connection has to hold across a room
during long transfers.

**Further, a study: our own Bluetooth controller.** We run the vendor's controller on the Bluetooth CPU today, but our own code can run
there too, and already has (`examples/ble_bare`, `examples/classic_bare` in the history drove the baseband directly with no vendor
controller). Whether to take over that CPU, what it buys (one program that knows both radios' schedules could share the antenna far
better than the rule above), what it costs, and a first experiment are in [own-bluetooth-controller.md](own-bluetooth-controller.md).

## The pool

All that waits for something is in **one pool of blocks with 1600 bytes**: received packets and data to send, TCP and UDP.
It is **one generic pool, and the shares in it are counters, not partitions**. No block belongs to a socket, a direction or a purpose: any free
one can hold a received packet, data to send or a part of a TLS record, and goes back to all. The table says how many must stay free for
whom when somebody asks for one more, not which.
1600 bytes hold one whole frame with all that the radio puts around it, and are a multiple of 16, as the DMA wants. To send little, a
block can be cut into three parts with 512 bytes for data.

| blocks that are counted for, with 8 sockets | |
|---|---:|
| always for the radio | 4 |
| a share for each socket to receive, 2 each | 16 |
| a share for each socket to send, one part each | 3 |
| for everybody: all others | 236 |
| **all**, 405 KB (`tests/net` with HTTP) | **259** |

**The pool takes all RAM that the program leaves.** `cyw_rest()` gives the chip program everything between the end of its variables and the 4 KB of the stack, and
`tip_start()` makes blocks of it. The number is counted at start and not chosen: 259 with sockets and HTTP, 215 with TLS
(`tests/tls`), see [Memory](#memory). Whoever compiles in more gets fewer, without a setting to change. What follows from it:

- Nothing else may have a size for a certain number of blocks. Received frames that wait for the main loop are a chain through the blocks themselves,
  not a list of 64 places, and a block that is cut into parts has the bits for them in the 16 bytes at its end.
- No block is zeroed at start, each only gets its link to the next. The image for the chip grew by about 100 bytes.
- **The floor:** the shares, and 4 blocks with which one socket gets room for 4 KB or a whole datagram to send while the others take nothing. That is 27 blocks
  with 8 sockets, and 43 with TLS; 46 and 64 with 16 sockets. If there is no room for them, the linker stops: "The chip has too little memory left for the
  blocks of received and sent data. Switch something off." With one spare block and not 4, a datagram of 1291 bytes waited for ever
  (virtual board), as it needs three parts while the last one is still open.
- With a pool at the floor everything works, but slowly: on a board 94 to 178 KB/s from it, and 423 to 568 with all blocks. `CYW_NET_BLOCKS` sets
  an upper limit, for tests of exactly that.
- The stack has its 4 KB and no more now, as there is no free memory below it. The watchpoint that stops a program whose stack is full lies at the end of these 4 KB.
- How much a socket may hold did not grow with it: its window is still at most 6 segments.

The Pico can read how many blocks there are, how many are free, and the fewest that were free since the start: `blocks`, `blocks_free` and `blocks_least`
in `net_health_t`. 12 cases of `tests/net.py` on a board left at least 209 of 276 free, before WPA3 took 16 of them.

The shares are what makes one pool safe: acknowledgements always find a block, and no connection can stop another one, however slow
its program reads. Of the rest, one socket may take three times what stays free. A promised TCP window is never taken back,
except from a client that has sent nothing and goes back into the line.

**Whoever was told a closed window is told when it opens.** A client that may have to wait for a socket gets a window of 0 with the first answer.
`tip_half_t.closed` remembers that, and when the client gets a socket, `tip_socket_t.opens` counts how often it still hears of its open window,
until its data comes. It makes no difference if the socket was free at once or somebody else's, closed or reset. In a connection whose program
did not read, reading opens the window again, and its share makes that possible whatever others hold. This one is told once: if that gets lost, the
other side asks, as TCP wants it.

One computer can have all 32 places of the waiting line, but not keep them from others: see [tcpip.md](tcpip.md#more-clients-than-sockets).

How long a client without a request keeps a socket, when the program has marked the connection with `spare`, as HTTP does:

- while nobody waits, the chip sets no limit. HTTP closes it after 5 s, and 10 s after the first byte of a request without an end;
- when others wait, **1.5 s**. Then it goes back into the line without a reset, as its request may only be lost (`tip_half_t.quiet`);
- there it gets no socket, also not a free one, until its request comes. Without one it gets a reset after **60 s**, or earlier when all 32 places
  are taken. `tests/tcpip/close.c` tests both, in `silent_clients` and `silent_for_ever`.

A ping is answered in the frame it came in, and takes neither a socket nor the Pico. If the radio's queue is full the answer waits there
for up to 200 ms.

**For TLS:** a received record of up to 16 KB waits in its packets until its tag has proved it. Its 13 blocks are
reserved together or not at all, as two halves would wait for each other for ever.

**How many TLS connections:** every socket can have TLS, there is no setting for it. What a connection keeps after its handshake are
its keys and counts, 464 bytes (`links` in `tls_tight.c`, 3.7 KB for 8 sockets); the handshake has its memory once, about 15.8 KB, and
connections that begin together do theirs one after the other. What differs with the memory is how many connections can get a record of
16 KB at the same moment without waiting for each other: the pool always keeps 13 blocks for one, and for one more with every 26 blocks
it has beyond the fewest it needs (`tip_records()`, in `net_health_t.tls_records` for the program). Only every second spare block
goes there, as what is kept is missing in the windows of all. Connections beyond that number work too: they take from the rest and take turns, and
one whose program does not read while others wait is ended, as before. With 56 blocks one set is kept. Four sets need 121 blocks with
8 sockets, 189 KB, and each of the fifth to eighth 26 blocks more, 41.6 KB, and no other memory: all 8 at 225 blocks. With all free
memory of the chip `tests/tls` has 215 blocks and so 7 sets.

## Between chip and Pico

There are no messages. The Pico reads and writes the RAM of the chip over the bus, by DMA on its side. The chip cannot reach the RAM of
the Pico.

- **The chip writes** a status for each socket: its state, how much can be read, where it lies, and how much may be written. One transfer
  gets that of all sockets.
- **The Pico writes** how far it has read and written.
- Each counter has one writer, and data is written before the counter that makes it valid.
- No word is ever written by both at the same time. The bus writes whole words, and puts back what was around our bytes.

A transfer costs 53 us and 0.5 us for each byte (measured). So few large ones are better than many small ones.

**The Pico keeps no buffer for data to send or received data of TCP.** `recv()` copies from the chip's block into the memory of the program, and `send()` from
there, or from flash, into the chip's block. That copy is the only one on the Pico.

**A message in pieces.** With `MSG_MORE` the bytes go into the granted blocks, and the chip hears nothing of them until the rest comes or the
room is used up. So a header, a body from flash and an end become the packets that one buffer would have given, without that buffer. If the
chip has to hear of a part before, `tx_end` says that the message does not end at `tx_in`, and TCP keeps a packet that is not full
(`more` in `tip_socket_t`) without a timer. It is a count and not a flag, as the chip can look between two words that the Pico writes: a flag that
was cleared before the new `tx_in` arrived let the unfinished packet go (virtual board, up to 4 of 22 messages in a run took one packet too many). The
hold only lasts while there is room for the rest: without a free block the packet goes, as only
its acknowledgement would bring one. HTTP and MQTT write the same way: `net_put()`, `net_more()` and `net_tell_news()` in `pico/sockets/socket.h`
are what `send()` is made of. They do not call it because what they write is made in steps, and only begins when all of it has room.

`send()` says itself that more follows while it waits for room. Before, a socket after a pause had room for 512 bytes, so each message over that
went out as two packets, and the second often waited for the acknowledgement of the first. Now each takes as many as its bytes need
(`tests/virtual/packets.py`). On a board, medians of 4 runs in turns with 40 messages each, before and after:

| for each message | frames on air, with repeats | frames that came |
|---|---:|---:|
| `send()` of 1000 bytes | 2.5, 1.7 | 4.1, 2.2 |
| `send()` of 3000 bytes | 4.2, 4.5 | 5.5, 4.5 |
| reply of HTTP with 601 bytes | 2.6, 1.6 | 4.8, 4.3 |

**To wait,** the Pico writes a number, looks once more, and sleeps. At the end of a round in which something has changed that
a call can wait for (the status of a socket, the answer for a name, our address, the link, a key, a question of TLS) the chip answers
that number with a signal over the data line. So no change gets lost, and nobody asks again and again; joining waits this way
too. Nothing gets lost between the look and the sleep either: the sleep is WFE, and the interrupt of the signal sets the event
that ends it (`pico/bus/cyw_idle.c`). What is left on a period: once a second a call that waits asks if the chip still runs,
and ten times a second while HTTP or MQTT have connections, for their time limits. So the Pico is asleep for
99.6 % of a wait, with 15 wake-ups and 6 transfers a second (before: 98 %, 305 and 296), and for 99.7 % of joining (before: not
at all); [tcpip.md](tcpip.md#sleeping) has the table.
Programs that do not want to wait in a call get one with `cyw_net_on_ready()`, and sleep in their own loop with
`cyw_idle_until()`. [api.md](api.md#the-pico-sleeps-while-it-waits) has what more can be saved on the Pico.

The other way there is no signal: the interrupt each 10 us wakes the chip, and it looks at the counters then.

## The time of day

The chip asks a time server (SNTP, `firmware/ip/time.c`) and keeps the clock (`firmware/sockets/clock.c`); the Pico reads it with one call,
`cyw_net_time()`, and need not wake for the rest. A question and its answer are one UDP packet of 48 bytes each. In every build with our
TCP/IP: with TLS from the first address on, as certificates need the time, else from the first call that asks for the time or names a server.

- **Which server.** `pool.ntp.org`, or the CMake option `CYW_NET_TIME_SERVER`, until the program names one with `cyw_net_time_server()`:
  a name or an address, at any time, asked at once. If the program wants it, the server that DHCP names (option 42) is asked first. A
  server that was given by its address, or by DHCP, and does not answer three times gives way to the one with the name. The choice is not
  kept over a restart: a program that wants that has the store (`pico/store`) for it.
- **How good.** The answer has the server's clock when the question came and when the answer left, and we know when we asked and when the
  answer came. So the time on the way is known, and the result is wrong by half of it at most, if the server is right. The Pico gets
  that bound with the time, and what the chip's clock may have drifted since.
- **How often.** Again before the bound reaches 100 ms (`CYW_NET_TIME_GOOD_MS`), and not earlier: the wait is what is left of the 100 ms
  after the last answer, at a drift of 40 ppm, and 64 s at least. That is 36 minutes after an answer that was on its way for 25 ms, and 15
  after one of 125 ms. Without an answer: after 2, 4, ... 128 s, as before.
- **An answer that was 200 ms or longer on its way** gives a bound of 100 ms or more. It sets the clock, and
  then counts as no answer: the question comes again after 2, 4, ... s. Each third time the name is asked for again, which gives
  another server of a pool once the time that the name is valid for is over.
- **The radio stays awake for the answer**, up to 500 ms. It would sleep 100 ms after the question, and an answer that comes later
  would wait at the access point for the next beacon, up to 102 ms: the way back is longer than the way there then, so the bound
  is worse and the time itself too. A board got a first answer after 218 ms this way, with a bound of 109 ms, while the next
  three had 10, 13 and 51. That this one was asleep is not proved: the round trip fits, and nothing else was recorded.
- **The clock between answers** is the chip's own, which goes on while the radio sleeps. Measured on one board against the clock of
  the PC, with no server to correct it: -9.1 ppm in 7 minutes without traffic, the receiver off for 53 % of the time, and -2.6 ppm in
  4 minutes with a packet each 20 ms. 40 ppm is four times that, for other boards and temperatures, which are not measured.
- Not there: more than one server at a time, and any check of who answers. Whoever can forge an answer sets the clock; a certificate
  with another name or root stays wrong all the same.

Board, at home with `pool.ntp.org`, `time.cloudflare.com` and an address of `time.apple.com`: 2 to 11 ms from the clock of the PC in 7
answers, with bounds of 12 to 63 ms (`clock` of `tests/net.py`).

## Pings of our own

`cyw_ping()` pings a host and gives the time until its answer in microseconds, or says that none came
([cyw_net.h](../pico/sockets/cyw_net.h)). POSIX has no call for it. A "ping socket" as in Linux would have measured on the Pico,
with the bus and its wake-up in the number.

**All in the chip** (`firmware/ip/ip.c`): the Pico gives the address and a limit, and reads the result. The chip finds the host or the
router (ARP), sends an echo request with 32 bytes of data and a random number in place of id and sequence, and takes the answer only
from that address with that number. The time runs from the moment the frame goes to the radio until the main loop reads the answer:
the wait for the channel, the air both ways and the other side are in it, ARP is not. One ping at a time, and a new one ends the last.
No answer within the limit is `ETIMEDOUT`; nobody with that address after four questions (3.7 s) is `EHOSTUNREACH`.

Measured on a board at home (channel 11, -36 dBm), 20 pings each, one right after the other (`icmp` of `tests/net.py`): the router
3.0 to 72 ms, median 4.3; the Mac, which is on another channel of the same router, 4.7 to 27 ms, median 8.9. The whole call on the
Pico took 0.6 and 2.5 ms longer (medians). All 40 were answered. A single ping after a quiet time was not measured: the receiver
sleeps between beacons then, so its answer can wait for the next beacon.

## Encryption

| | by | |
|---|---|---|
| Wi-Fi, all that is sent, and received frames for us | MAC | no time of the CPU |
| Wi-Fi, frames to everybody | CPU, AES of the ROM | 171 us for 88 bytes: 124 for ten blocks of AES, 18 for the bytes, and about 29 for the looks in between (measured) |
| Wi-Fi, frames to everybody in mixed WPA/WPA2 networks | CPU, TKIP | only for reading |
| keys of the network | CPU, SHA-1, SHA-256 and AES of the ROM | joining, and new group keys |
| Wi-Fi, management frames with WPA3 | CPU, AES of the ROM | the MAC knows only the nonce of data |
| TLS | CPU | the AES of the MAC only works on frames |

Received text of TLS is given to the program only when its tag was right.

## WPA3

WPA2 makes the key of the network from its name and password. Whoever records a join can try passwords at home, as fast as the computers allow. With
WPA3 both sides first prove to each other that they know the password (SAE), and only then there is a key, a new one for each join. Who listens learns
nothing that helps to try passwords, and who tries one needs the access point or the board for each try.

| | where |
|---|---|
| which access point, and what comes when | `firmware/wifi/join.c` |
| the frames of the handshake: tokens, repeats, no answer | `firmware/wifi/sae_join.c` |
| its calculations beside the main loop, one at a time | `firmware/wifi/sae_work.c` |
| the handshake: commit, confirm, the keys | `firmware/wifi/sae.c`. It knows no frames and no time, and serves both sides |
| the password as a point of the curve, points and numbers | `firmware/wifi/sae_curve.c` |
| the curve P-256 (group 19), the only one that every access point must have | micro-ecc, the same as for TLS: `firmware/crypto/ecc.c` |
| the four messages about keys, as in WPA2, but with SHA-256 and AES-CMAC | `firmware/wifi/wpa.c`, `kdf.c`, `cmac.c` |
| protected management frames to everybody, and the question whether a goodbye is true | `firmware/wifi/protect.c`, `query.c` |
| SHA-256, AES | ROM |

**Joining:** commit to the access point, commit back, confirm, confirm back, then the request to join and the four messages as with WPA2. An access point
with much to do may ask for a token: the same commit goes out again with it. Without an answer for 1 s the message is repeated, three times at most.

**What the access point of the vendor firmware does** (seen on a board), and what we do about it:

| it | we |
|---|---|
| sends its confirm right behind its commit, and not again before we repeat ours | keep a confirm that comes while we calculate, and check it after ours went out |
| refuses a station that can protect management frames but does not insist on it (status 45) | insist on it, when we join with WPA3 |
| with WPA2 and WPA3 together does not take our encrypted goodbye. To the next commit it answers as if it was a join without SAE | give up this try at once, say goodbye without encryption, and search again. The join then takes 2 s more |
| sends a new key for everybody with the version 3 in its message, where the standard says 0 for WPA3. Both mean AES-CMAC and the same key wrap | take both there, and answer with the same |

**Which way:** if any access point of that name offers WPA3 in the search, only those are candidates, also if one with WPA2 is stronger. A network with both
("transition mode") is joined with WPA3. Once we have been in a network with WPA3, no access point of that name is joined with WPA2
until the chip starts again: else anybody could open one and record a proof to try passwords on at home. What stays open is the very first join
when the real access point is not heard. The user can want WPA2: 64 hexadecimal digits in place of the password are its finished key and can be
nothing else. We take WPA3 only with protected management frames and AES for everything, as the standard demands it. When a network is there
but not in a way that we take, `cyw_net_join()` ends with `EOPNOTSUPP`.

**Where the password is:** in `password` of `firmware/wifi/join.c`, in the RAM of the chip, as long as the board is in the network or wants to be: each new
join needs it, and the chip comes back without the Pico. A copy for the calculation is in `sae_work.c`, with the point made of name and password. All of it
is erased when the board leaves or joins another network, with the stack of the calculation after each join. The Pico keeps nothing, and the argument of the call is erased at once.
Before, the chip had only the finished key of WPA2. That opens the network as well, but not others with the same password. For WPA2 the chip makes that
key itself now, once, after the search (2.2 s in slices of 3 ms).

**Protected management frames** (802.11w, always with WPA3): after the keys are there, a goodbye without protection is not believed.

| | what we do |
|---|---|
| a goodbye without protection, for us | we ask the access point, encrypted, whether it still knows us (SA Query), each 0.2 s. An answer: all stays. None for 1 s: it is true, we search |
| a beacon that says that the access point has just started, or frames that do not open for 5 s | the same question: anybody can send those, too |
| a frame to everybody | its proof (BIP, AES-CMAC) has to fit, and its number has to be higher than all before. Else nothing happens |
| encrypted, for us | opened in software, with a count of its own, as it may overtake data |
| the access point asks us | we answer |
| we leave | the goodbye is encrypted |
| the access point says at a join "come back later" (status 30), as it believes that we are still there | we ask again after the time that it gives |

**Two ways from the password to a point.** The access point says which it can, and the newer one is used if it can both:

| | per password and network | per join |
|---|---:|---:|
| hash-to-element | 1192 multiplications modulo p | 2836 |
| hunting-and-pecking | | 12011 |

After that both are the same: three times a point by a number, 2836 multiplications each. Measured on a board by hash: 130 to 147 ms
of the CPU before our commit and 101 to 107 ms before our confirm, in 20 to 28 slices of which the longest had 7 ms. Of the 3072 bytes of the second stack
at least 1368 stayed free. By hunting it should be about 0.33 s in all. That is an estimate, not measured on a board yet.

**What the time tells others.** With hunting-and-pecking the password decides which of its candidates is the first good one, and in
early WPA3 devices the time showed it ("Dragonblood", 2019). Here:

- All 40 candidates are always calculated, and the good one is chosen without a branch. Both candidates of hash-to-element, too. `tests/sae_native.py`
  counts: the number of multiplications is the same for 200 passwords.
- The square that is tested gets a random factor first, an inversion too, and the points for a multiplication begin with a random scale.
- It is not free of all traces: the multiplier of a Cortex-M3 takes 3 to 5 cycles, depending on the numbers, and so do corrections after an addition. This is
  well below 1 us in calculations of 50 ms and more, which are interrupted each 10 us by the radio and stop each 5 ms. We know of no way to
  see it from outside, but have not proved that there is none. Somebody with a probe on the board is another matter, and could read the RAM as well.

**What is refused:** numbers outside of 2 to the order, points that are not on the curve, a sum without a point, another group, a list of
refused groups with ours in it (somebody has changed our commit), and a confirm that does not fit. A commit that is not allowed is ignored like our
own one sent back to us: anybody can send it, and the right one may still come.

## Memory

RAM of the chip for our program: about 505 KB, with a stack of 4 KB at the end. `tests/net` with 8 sockets,
builds of 2027-01-01, and of 2027-01-02 with our own firmware. The pool counts as 32 blocks here; since then it takes all that is free:

| | program | free |
|---|---:|---:|
| vendor firmware, lwIP | 172 KB | about 20 KB |
| vendor firmware, our TCP/IP | 47 KB | about 145 KB |
| own firmware, lwIP | 246 KB | about 259 KB |
| **own firmware, our TCP/IP** | **147 KB** | **about 358 KB** |

The pool had 50 KB of the 147, and code and constants 61 KB. With TLS it was 246 KB (`tests/tls`): 88 KB for a pool of 56 blocks, 104 KB of
code and constants. Now [the pool](#the-pool) has what is free, too. With 8 sockets and HTTP:

| | blocks | KB |
|---|---:|---:|
| sockets and HTTP | 259 | 405 |
| and the access point | 251 | 392 |
| and Bluetooth LE | 217 | 339 |
| TLS, `tests/tls` without HTTP | 215 | 336 |
| TLS, HTTP, MQTT and the access point | 207 | 323 |

WPA3 is in every build of our firmware, and costs 15.3 KB of code and constants and 7.5 KB of variables (3 KB of them are the stack for the curve). With TLS,
which has the curve and SHA-256 already, it is 9.1 KB and 7.5 KB. Both by the program of 2027-01-02 with and without it.

AES-GCM has one key ready for use, in 508 bytes of RAM (`ready` in `firmware/tls/aead.c`): 256 for the table of GHASH and the rest for AES. They
are there once for all connections, for the direction used last. The table is made from the key, so it cannot be in flash. Each change of the key
or the direction makes it again. ChaCha20 needs none.

Flash: 195 KB less than with the vendor firmware (both not packed).

## Radio limits

As the vendor firmware, with its tables:

- **Power**: 16.5 dBm for all rates, 16 for MCS 5 to 7. The chip measures what goes out and holds it there, see [below](#transmit-power-and-calibration).
- **Channels**: 1 to 11 (`CYW_CHANNEL_FIRST`, `CYW_CHANNEL_LAST`), as an access point and for anything sent without having heard somebody. On 12 and 13
  it only listens, and sends only in a network that it has heard there. The vendor firmware does the same with its setting for the whole world,
  the default of pico-sdk.
- **Country**: there is no setting, because it would change nothing. The vendor's table has 51 entries, and all of them have the same
  limit for each rate, 18 dBm on channels 1 to 11. Only the one for the whole world also has 12 and 13, where one has to listen first.
  `tools/vendor_tables.py` checks that and stops if a later file differs: then a setting is needed.
- 20 MHz, and it waits for a free channel and a random time before each frame.
- While it searches it only listens. The vendor firmware also asks (probe requests), and ours may.

The radio approval of the Pico W does not cover a program without the vendor firmware.

### Transmit power and calibration

`firmware/radio/cyw_power.c`, with functions in the ROM of the chip. `start()` in `wmac.c` calls it once, on channel 1:

1. **I/Q and carrier correction** (`ROM_TX_IQ_CAL`, 4.4 ms). The chip sends itself a tone and finds what makes the mirror image and the carrier
   smallest. Without it nothing of 48 and 54 Mb/s arrived at full power.
2. **The loop that holds the power** (`ROM_TX_POWER_START`). It finds the zero of the detector with a few weak test frames. From then on
   the chip reads the detector in each frame and picks one of 128 steps of the transmitter for the next. After about 15 frames it is there.
3. `cyw_power_most()` writes the target and how far each rate stays below it.

The calibration takes about 5 ms and does not wait for a free channel; the vendor firmware does the same.

**Again when it gets warmer.** The main loop looks at the temperature once a second (0.13 ms) between two frames. If the chip is 20 degrees warmer or
colder than at the last calibration, the limit of the vendor firmware, the zero of the receiver and all of the above is measured again.

**Three values that are in no data sheet** decide if the ROM functions work. They are in a structure that the vendor firmware fills in, found by comparing its memory and
registers with ours, while its CPU stood still:

| | value | without it |
|---|---:|---|
| when the detector looks in a frame, `PHY_TX_DETECT_AT` | 200 | 0: the transmitter is not on yet. It always reads the same, and the loop steers blindly |
| level of the tone for I/Q, 0x4bf | 0x92 | the correction is 0 |
| 0x4be, its meaning is not known | 7 | another correction each time, random |

With them 36 calibrations over 9 starts gave the same correction, within 4 steps. In the first try, before the detector worked, the loop was told
10 dBm and sent 3 to 6 dB more than our old setting of 10 dBm (about 300 short frames). Nothing may use the loop without the detector.

With the loop on the temperature sensor reads with the other sign, and `cyw_radio_temperature()` takes care of it.

**Measured.** Strength at the other board and good frames of 100 at the first try, 450 bytes, channel 11, boards a few cm apart. The second number is with a
receiver that hears about 50 dB less:

| | vendor firmware, a to b | ours, a to b | ours, b to a |
|---|---:|---:|---:|
| 1 Mb/s | 73, 76 at -14 dBm | 77, 65 at -10 | 88, 89 at -9 |
| 24 Mb/s | 71, 87 at -10 | 84, 70 at -10 | 86, 66 at -10 |
| 36 Mb/s | 78, 82 at -10 | 100, 83 at -10 | 91, 95 at -10 |
| 48 Mb/s | 82, 92 at -12 | 80, 99 at -11 | 82, 73 at -11 |
| 54 Mb/s | 65, 79 at -11 | 90, 73 at -11 | 71, 68 at -12 |

From b to a it is the second of two runs; the first had 40 to 91 in the same places. The vendor firmware on b stopped in the middle of its run, so there is no full comparison for b.

Board c to a, farther apart, at the first number:

| | 1 Mb/s | 24 | 36 | 48 | 54 |
|---|---:|---:|---:|---:|---:|
| vendor firmware | 78 at -23 dBm | 60 at -20 | 58 at -19 | 74 at -19 | 73 at -20 |
| ours | 82 at -22 | 94 at -22 | 90 at -23 | 84 at -17 | 81 at -22 |

Long frames of 1500 bytes, `tests/ht.py`, good of 50 at full power: a to b 46 at 48 Mb/s and 37 at 54, b to a 42 and 30. At 8 to 14 dBm 54 Mb/s had 42 to 44 and 29 to 42.
MCS 6 and 7 stay poor: 37 and 23 from a, 0 and 13 from b. Why none of the 50 arrived there is not known, at 14 dBm it was 34.

TCP on board c, old and new firmware in turns, 1 MB: the first run with the old one had 597 to 857 KB/s, all later ones 325 to 465 (new) and
340 to 413 (old). Two hours later it was 131 to 418 (old) and 370 to 446 (new). So the channel changes, and the new one is not slower.

The same settings differ by 20 from run to run, so this says "as good as", not "better". The strength from a to b, at 24 to 54 Mb/s: within 1 dB of the vendor's at full power,
within 2 at 14 and 10 dBm but for one row with 4 (36 Mb/s at 10 dBm). At 1 Mb/s ours was 4 to 6 dB stronger there, and from c to a only 1 dB; why is not known.
From c to a the others differ by up to 4 dB in both directions. Here the chip's own reading is within 1 dB of what it was told. Nobody has measured the power in dBm with an instrument.

**Left out: the predistortion of the amplifier**, which the vendor firmware uses. With ours it made frames of 24 Mb/s and more unreadable and the
loop restless, up to a reading of 21.9 dBm. Why is not known, and without it ours is as good.

### The vendor's tables

`firmware/radio/vendor_tables.h`. `python tools/vendor_tables.py PICO_SDK_PATH` makes it from two files in pico-sdk, `lib/cyw43-driver/firmware`, and with
`--check` it says if the header is still the same (`tools/ci.sh` does). Only numbers, and only those that we use:

| | from | what |
|---|---|---|
| `cyw_chan_tab` | firmware file, 0x2a082 | the oscillator for each channel: registers of the radio |
| `cyw_tx_gains` | firmware file, 0x2b166 | the 128 steps of the transmitter |
| `CYW_DETECTOR_...`, `CYW_DSSS_MORE` | `wifi_nvram_43439.h`: `pa2ga0`, `cckpwroffset0` | from the reading of the detector to the power at the antenna of this board |
| `cyw_tx_most` | the same file: `maxp2ga0`, `cckbw202gpo`, `legofdmbw202gpo`, `mcsbw202gpo`, `txpwrbckof`; and the table of countries at the end of the firmware file | highest power for each rate: the lower one of the board's limit (21 dBm, less for fast rates) and the country's (18), less 1.5 dB |
| `CYW_CHANNEL_FIRST`, `CYW_CHANNEL_LAST` | the table of countries | where every country lets us send without having heard a network |

## State

2027-01-01. "Board" = ran there without an error that is known and open.

| layer | | state |
|---|---|---|
| radio | start, channel, receive, send at 1, 6, 24 Mb/s | board |
| | time that we reserve, and the rate of our answers | board: as the standard says, before it was 314 us for each frame instead of 44. Fewer repeats are not proved: 937 transmissions for 1 MB before, 917 now, which is within the scatter |
| | answer to RTS | board: 400 of 400 datagrams on a full channel, 46 of 200 before |
| | AES of the MAC for short frames | board: their answer does not wait for the checksum of the CPU any more. Data that came twice in transfers of 7 MB, in turns, 3 each: 31, 37 and 15 frames, 136, 99 and 142 without it. It was taken out once, as links went deaf after some MB (next two lines), and it made the access point repeat its RTS, which is over since our CTS is in time: 118, 195 and 59, and 153, 217 and 129 without it |
| | the verdict of the AES of the MAC | `WRONG` is valid only when `AES_STATE` is 0. We read `WRONG` first, and the unit could finish between the two: a damaged frame was acknowledged and given on, and its number, which was garbage, made every later one an old one. Board, both orders in turn: of short frames with a wrong key 381 of 6505 were called good before, 0 of 6498 now; of whole ones 30 of 46366 were thrown away before, 0 of 44686 now. Long frames had the fault too, 2 of 2206. Nearly all at 24 Mb/s |
| | a frame that breaks off | if it was for the MAC to decrypt and broke off before byte 54, we told the DMA of it all the same, and after that the DMA brought nothing until the next start. Board, with the receiver switched off for some us in each 8th frame, and short frames decrypted by the MAC too: dead after 7 and 10 s before. Not seen without that damage |
| | is it this frame | what the DMA brought must have the same bytes 20 to 31 (numbers of the frame and of the packet) as the beginning in the shared memory. If not it is dropped and counted as `strange`, and its numbers change nothing. It may be acknowledged already, so the sender does not repeat it: TCP does, a datagram is lost. Only on the virtual board: 13 of 13 shifted ones found, 0 without the check |
| | frames at 6, 9 and 12 Mb/s | the end of a frame was expected up to 28 us too late, as we took the lag of `MAC_RX_BYTES` for shorter than it is. Two boards, `tests/rates.py`, encrypted frames of 1500 bytes, 50 each: 5, 23 and 37 were taken before, 50, 50 and 49 now. An access point goes down to such rates when frames get lost, and then we lost even more. The command `radio` of the test programs shows the rates of the data for us (`at_6=...`) |
| | other rates | `tests/rates.py`, 1 to 54 Mb/s: nothing with a wrong key or a wrong checksum was given on, and the AES was through at our first or second look. From 1 to 36 Mb/s at most 2 of 50 good ones were lost. At 54 Mb/s it was 4 to 56 %, also without encryption, see [who loses 64-QAM](80211n.md#who-loses-64-qam) |
| | RTS before the frames for us | the access point on channel 11 asks 0.5 to 0.9 times for each data frame, before short ones as well as long ones. We answer 99 %. 7 to 34 % of them come again without data in between. With the lag of 6 and of 27 bytes it is the same (3 runs of 7 MB each in turns: 0.63, 0.63, 0.88 and 0.62, 0.62, 0.87). The one on channel 6 asks 0.04 to 0.12 times, with the same firmware and boards, so it is not what we say when we join. |
| | CTS in time | board, channel 11, RTS that were followed by another RTS and not by data: of those answered without waiting for the checksum 4 % (79 of 2013), of those that waited, in the same program, 63 % (3367 of 5383). Now none waits, and it is 3 % (121 of 4371). In whole transfers of 7 MB, in turns with the version before, 3 each: 153, 217 and 129 such RTS, 580, 278 and 406 before. It still changes from run to run: 47 to 620 in six later runs within one hour, with two builds of the same code in turns. Why is not known. `tests/rates.py` is complete, so the addresses are not read too early at any rate |
| | open: a wait of 25 s | seen once, before the line on 6, 9 and 12 Mb/s, with the receiver switched off in each 8th frame, channel 6, -55 dBm, TLS to the board. TCP waited behind a gap of one segment, and no segment came for 25 s, until the time limit of the test. The DMA and the pool were in order, frames for us were still acknowledged (16 in 8 s). If the access point repeated it at a slow rate, that line explains it; the rates were not counted then. Not seen again in 19 such rounds on channel 6, 9 of them still with the old lag |
| | queue for sending | board. No gain in speed proved |
| | DMA straight into the block | board: 1 MB and UDP in both directions at home, no frame missing |
| | choice of the rate | tried, no gain, not built in: 24 Mb/s stays, see [the numbers](net-without-firmware.md#a-choice-of-the-rate-that-was-not-worth-it) |
| | 802.11n | studied, [80211n.md](80211n.md). Board: single frames go both ways, MCS 0 to 4 with few losses, MCS 5 to 7 with many. Aggregates: the MAC makes them and finds the parts, but only the first part arrives right; the Block Ack is in time |
| | sleep between beacons | board, two of them, in turns with the same program that never sleeps: receiver off for 76 to 89 % of the time at home without traffic, for 69 to 77 % with one ping each second. All pings came back, after 87 to 99 ms on average and not 11 to 17. Broadcasts heard: 57 to 60 of 60, and 56 to 58 without sleep (4 runs each). What it saves in mW is not measured yet |
| | transmit power, I/Q correction | three boards, `firmware/radio/cyw_power.c`: as strong and as clean as the vendor firmware, see [above](#transmit-power-and-calibration) |
| | calibration with the temperature | board: made to do it each second instead of at 20 degrees, 27 times in transfers of 7 MB, without an error. A real change of 20 degrees was not tried; the transfers went from 30 to 42 degrees |
| joining | WPA2, WPA3, mixed WPA/WPA2, in the chip, coming back | board: after 2 and 12 s without the access point, and the Pico did nothing |
| | new keys for the frames to everybody, and for ours | board: 44 and 27 new keys, one each second, all answered |
| | the last of the four messages got lost | PC (`tests/virtual_native.py`): the access point has no keys then, and repeats the third without encryption. We answer it the same way, and install nothing again. Only until the first frame with the new key |
| | an access point that starts again | PC (there, too): its clock goes back, also if the last beacon was the one of the search |
| | new keys for ours, and the last message got lost | PC (there, too), not yet on a board: the access point repeats the third with the old key. That one stays until the first frame with the new one, and the answer goes with it: 1 s without traffic, 6 s before. While there are two, the MAC takes the other one after each frame that does not open, as that comes again, and the CPU tries both for the frames that it opens |
| | new keys for ours while we send at full speed | board: in 10 of 10 runs of `pair` in `tests/rekey.py`, 526 new keys, the data went on and we never had to join again. Before, 6 of 6 failed. In the 2 that recorded the numbers the access point had begun with the old ones, and 2 more runs showed this for 4 of 108 keys. An answer that waits for the queue, and joining again when the keys do not fit: PC (`tests/join_native.py`, `tests/virtual_native.py`) |
| | a network that is silent | PC (there, too): we leave after 5 s without a beacon and without a good packet. Before, beacons alone counted: if they did not come, all stood still for 4 to 8 s, and up to 10 s for TCP |
| main loop | a round should be short | board: at most 2 to 6 ms in all runs without TLS, up to 190 ms before. The CPU had waited in the interrupt for each frame. With TLS only measured without this change: up to 270 ms in 12 transfers and handshakes. The two over 100 ms, 205 and 270 ms, were spent in `link_round()`, which goes on until no received frame is left, and not in TLS. A handshake alone makes rounds of up to 71 ms |
| | WPA3, both ways to the point, tokens, lost frames, protected management frames, no step down to WPA2 | PC: against an access point in Python that shares no code with ours (`tests/virtual_native.py`), on a [virtual board](tests.md#virtual-boards), and 300,000 random frames with a sanitizer (`tests/join_native.py`). Board, against the access point of the vendor firmware: WPA3 only 4 of 4 joins in 2.4 to 2.9 s, WPA2 and WPA3 4 of 4 in 2.5 to 4.5 s, each time with WPA3 and with TCP after it; a wrong password and a finished key are refused. 10 new keys for everybody and 10 for the two of us, none without an answer, 8 transfers of 1 MB at 343 to 570 KB/s, and back 2 to 3 s after the access point started again. By hunting only on a PC, and no other access point than that one was tried |
| | open networks, roaming | missing |
| pool | received packets and data to send | board: all blocks came back. Never without a free one |
| | TLS records of 16 KB | PC: random tests. Board: one connection, and two at once with 300 KB each way. Three or more at once: PC only |
| TCP/IP | TCP, UDP, DHCP, DNS, ping (answers, and [pings of our own](#pings-of-our-own)) | board: all with the pool, DNS before it. 1 MB at 240 to 590 KB/s from the board and 57 to 904 to it, in 36 transfers with three boards; most of those to it above 400. Open: the slow ones to it, 5 of the 18 took below 300, see [Next](#next-from-the-bottom-up). Before the receiver took all frames it was 195 to 410 each way, and 190 to 290 with lwIP in one run. PC ([virtual board](tests.md#virtual-boards)): a DHCP lease of 60 s is renewed at half of its time, 100 s of transfers. Before, each lease below 120 s ran out and was asked for again from the start |
| sockets | as with the vendor firmware | board: 7 cases of `tests/net.py` with the pool, more before it. PC: all of `tests/net.py` with a [virtual board](tests.md#virtual-boards), which has the real `wmac.c` on a model of the MAC |
| TLS | client 1.2, on every socket | board: four connections at once with 300 KB each way in 14.1 and 14.6 s (165 KB/s in all, each direction), and four handshakes begun together in 1.29 and 1.35 s, one alone 0.33 and 0.36 s, with 56 blocks, so one kept set of blocks for a record (`tests/tls.py four`, before it had the four downloads in records of 16 KB). All of `tests/tls.py`, and the program that decides about a server (`verify`), before that. 1 MB at 250 to 530 KB/s each way with ChaCha20, 109 in one run, and 155 to 290 with AES-GCM, a handshake in 0.33 s, 0.07 s with an old session. A long record is decrypted one packet at a time, and after 5 ms others get a turn. For 1 MB the CPU works 1.7 to 2.1 s with ChaCha20, which we ask for first, and 3.7 to 3.9 s with AES-GCM (4.4 to 4.6 before GHASH had a table) |
| | client 1.3 | PC: the handshake alone, [tls13.md](tls13.md) |
| HTTP | client, also over TLS, and server | board. Clients for whom there is no socket wait in line: 20 that keep their connections with 8 requests each, all answered in 18 of 18 runs, see [tcpip.md](tcpip.md#more-clients-than-sockets) |
| MQTT | client, also over TLS; the pings come from the chip | board, with Mosquitto: all 13 cases of `tests/mqtt.py` with and without TLS, in one of them 3000 messages each way and none lost. Run again on 2027-01-02, after the changes to receiving, sleep, keys, the access point and Bluetooth: all pass, on two boards and on a virtual one; the 3000 each way took 17.2 and 19.2 s, 13.9 and 15.0 s with TLS |
| time of day | SNTP in the chip for programs, the server at run time | board: 2 to 11 ms from the PC's clock, see [The time of day](#the-time-of-day). PC: `tests/tcpip/services.c`, and a virtual board with a second server that is 1000 s ahead |
| waiting | signal to the Pico | board: `on_ready`, 300 of 300 signals came |
| | the Pico sleeps while it waits | board: `idle` 99.6 % asleep, 15 wake-ups/s; `wake` 200 of 200 in time |
| | chip sleeps until the next timer | planned. Of no use before the radio has an interrupt for each frame: today one each 10 us wakes it |
| Bluetooth | LE next to Wi-Fi, the antenna follows the Wi-Fi receiver | board, two of them: [the table](#bluetooth-next-to-wi-fi). Across a room, and a phone or computer as the other side: not tried |
| access point | with `CYW_NET_AP`, 4 stations, WPA2 or open | board, ours and the vendor firmware as the station in turns, channel 6, beside other networks: all cases of `tests/ap.py` but `new_password`. TCP to and from a station with our firmware 492 to 866 and 617 to 859 KB/s, with the vendor firmware 470 to 498 and 360 to 550; from one station to another 214 to 272. Broadcasts and single frames for a station that sleeps: 30 of 30. 20 joins: 1.5 to 1.9 s (vendor) and 2.8 to 3.0 s (ours). One that vanishes is gone from the list after 66 s. Phones and computers as stations: not tried |
| | another password while stations are there | board: they are out at once, the old password is refused and the new one works. The vendor firmware as the station says for at least 36 s that it is still in the network, so `new_password` fails with it. With ours: PC (virtual boards) |
| others | ESP-NOW, mDNS, HomeKit, ESPHome | only with the vendor firmware or lwIP |

## Next, from the bottom up

1. Measure what sleep between beacons saves in mW. Start the MAC again when frames come and none of them is good.
   A program for the small processor in the MAC that wakes the CPU when a frame begins comes later. Tried: its interrupt is on line 2, answered
   after 0.3 to 0.5 us on average and 2.7 at most (measured twice, all of 3985). With it a look each 100 us is enough while nothing happens, and the
   CPU share in quiet falls from 10 or 11 to 7 or 8 %. While 1 MB goes through nothing changes (29 to 35 %), nor do speed and repeats
   (three rounds in turns). So it is not built in.
2. Keep quiet while others have reserved the channel (NAV), before a CTS and before our own frames, as the standard asks. First count how often a
   frame of ours begins inside a reservation of somebody else, and how many of those are not acknowledged, against those outside. Then build it
   and show the same counts again. An earlier count found little difference, 29 against 25 %
   ([net-without-firmware.md](net-without-firmware.md#reservations-of-others-are-not-why-our-frames-get-lost)), and did not look at what it costs the others.
3. Rates above 24 Mb/s: our sender is good enough for them now, see [transmit power](#transmit-power-and-calibration).
4. Slow transfers to the board. They are slow because the access point sends to others, and other networks take the channel. Nothing of ours waits:
   - in between nothing comes for 60 to 200 ms, while our window is open, all blocks are free and our ACK is out. It is not power saving: in
     338 of these gaps no frame of ours said that we sleep, and no beacon that something waits for us;
   - in 100 ms without a frame for us the access point sends to other devices for 28 % of the time, and other networks for 28 %. In 100 ms
     with 40 and more frames for us it is 4 and 12 %. The speed follows that (31 transfers, correlation -0.77 with the first of them);
   - nearly all data comes at 24 Mb/s, also in the slow ones, and an answer in time to each RTS does not help: 6 % repeated and not 14, but
     310 KB/s and not 324 (medians of 16 each, in turns);
   - the PC's own Wi-Fi is not the reason. A datagram there and back takes 9 to 10 ms to the PC, which has another channel, and 22 to 24 ms
     between two boards (medians of 300);
   - the vendor firmware with the same TCP is not clearly faster: 214, 367 and 147 KB/s on three boards, ours 246, 336 and 393 (medians of 16
     each, in turns), better in 7 of 12 rounds. On the third one the vendor firmware had 255 and ours 190
     about five hours earlier, so one board at one time proves nothing here;
   - a window of 16 packets and not 6 helps: 291, 395 and 474 KB/s in the same runs, better in 11 of 12 rounds. Not built in yet: that was with a pool of 32
     blocks, and TLS and many clients have to be measured with it.
5. Frames to us over 500 bytes that are not encrypted: the CPU cannot read them, and the MAC decrypts nothing there. We say "no answer" if the
   answer to our request to join is so long. At home it has 87 bytes, and the messages about keys 135 and 239 (7 times each). Those cannot be
   longer than about 390, as we take at most 256 bytes of keys. Our own access point (`addons/ap`, 5 times): 64, 135 and 229. Others
   are not measured.
6. Later: 802.11n, an interrupt for each frame and not each 10 us, then sleep of the chip between frames.
7. Short frames that come and go between two looks. The CPU looks at the radio each 10 us, and the MAC shows a frame from 26 us after its
   beginning until 5.5 us after its end (30 us at 6 Mb/s). An RTS at 24 Mb/s is 28 us long, so it shows for 7.5 us: when no look falls into
   that time, the board never knows that it came. No counter moves, and no CTS goes out. Measured on the virtual board with a trace of
   each look and each frame, RTS 0.1 to 0.2 ms after the answer to a ping: 145 of 160 had one look in those 7.5 us and all of them got a
   CTS, 15 had none and got none. Each look took less than 8 us there, and 10 us lay between two, so it is not a long look, and not the next
   frame being prepared. How many are lost depends on when the RTS begins between two looks: 3 to 5 % in runs without the trace, up to
   15 % with four runs at once, none of 240 when the RTS came 3 ms after the ping. Acknowledgements at 24 Mb/s are as short, but we look
   for those at the right time. At 6 and 12 Mb/s and at 1 Mb/s the frame shows for longer than 10 us.
   Not known: if a real board loses them too. Its counters cannot tell, as such an RTS is not counted: "we answer 99 %" above is of those
   that were seen. The first step is a count of frames that were there and over at a look (`MAC_RX_BYTES` is not 0 and no signal), on
   a board. If it happens there, the fix is the interrupt when a frame begins (item 1, tried and not built in), or a look each 5 us.
   `tests/virtual/stranger.py` asks in this way, and allows half without CTS for it.

The reasons are in [stock-gaps.md](stock-gaps.md).

### To do: roots that can be changed in the field

Today twelve roots of the web are built in (`pico/tls/tls_roots.h`), and `cyw_tls_roots()` takes another table, which the program
has to have in the form that `roots.py` makes. Authorities replace their roots every few years, so a device in use for long needs:

- **Add and remove.** One root at a time, from a certificate in PEM or DER that the program got at run time, next to those built in or
  in their place. This is also the way to trust a server's own self-signed certificate.
- **Keep.** The list survives a restart: in the flash of the Pico, written so that a power cut leaves the old or the new one.
- **Update.** New data only, not new firmware. A new list must be signed with a key of the maker of the device or come from a server
  that is pinned, and must be newer than the one in use. Else whoever sends it decides whom the device trusts.
- **Revoke.** A list of refused keys, by their SHA-256, that is checked for each certificate of the chain and not only for the
  server's. It is updated in the same way, and wins over a trusted root. Sessions kept for such a server are dropped.
- Not planned: asking the authority for each connection (OCSP) or loading its complete lists (CRL). It costs a second connection or
  much memory, and when it fails the choice is to trust anyway or not to connect.

### To do: a certificate of our own (mutual TLS)

Today the chip proves nothing about itself: it checks the server, and the program logs in with a password or a token. Some servers
ask the client for a certificate, and AWS IoT and many MQTT brokers accept nothing else. That needs:

- **The handshake.** Answer the server's CertificateRequest with our certificate and a signature over the handshake, with RSA or
  P-256. Both are in the chip already, for checking servers.
- **Keep.** A certificate and a private key for each board, in the store in the flash of the Pico. Like the Wi-Fi password the key is
  not encrypted there, unless the store learns that.
- **Load.** A call that takes them in PEM or DER at run time, and a tool that puts them on a board.

A TLS server on the board, which does not exist yet either, needs the same storage and the same signature.

### To do: more of roaming

Moving to a better access point of the same network by our own decision is being built. Wanted beyond that, whether the vendor
firmware has it or not; the aim is to do better than it:

- **The access point asks us to move** (802.11v, BSS transition management). It knows which of its fellows is less busy, and it
  announces when it will throw us out. Answer the request, weigh its candidates with what we measure ourselves, and move before the
  link is cut. Only from the access point that we are joined to, and only in protected frames where the network protects them.
- **The channel changes** (channel switch announcement, in beacons and in action frames). Follow the access point to its new channel at
  the announced beacon without joining again, and send nothing on the old one from then on.
- **A list of neighbours** (802.11k, neighbour report). Ask the access point which others of the network there are and on which
  channels, so that a search listens on two or three channels and not on all. Also its measurement requests, as far as they are cheap.
- **A fast move** (802.11r, fast transition). The keys for the next access point are made before the move, over the air or through
  the old access point, so that a move takes two exchanges and not the whole join. With WPA3 also the kept key of an access point
  that we have been with (PMK caching), which is being built.
- **Measure.** For each: the time without traffic at a move, frames on air, and receiver-on time, against a move without it and
  against the vendor firmware.

### Goals for later: TLS 1.3 and what builds on it

Only after the steps above. Of TLS 1.3 there is a study and a handshake on the PC, [tls13.md](tls13.md), in no program for the chip yet. In the
order in which they need each other:

| | needs | why |
|---|---|---|
| TLS 1.3, next to 1.2 | its handshake and key schedule. Ciphers, curves, hashes and RSA-PSS are there. PC: a handshake with OpenSSL, also with sessions | one round trip less, the certificate is not sent in the clear |
| our own code instead of BearSSL | TLS 1.2 and 1.3 in one handshake of ours, and our own check of certificates | BearSSL has no 1.3. About 20 KB of it are in the program (code and constants), our records and the AES and SHA-256 of the ROM already replace parts |
| DTLS | the same handshake over UDP, with repeats and a window against replays | CoAP and other protocols over UDP |
| QUIC | TLS 1.3, and streams, repeats and congestion control of its own over UDP | each packet is decrypted alone and fits one block of the pool, so no record of 16 KB has to wait. A connection can survive a new address |
| HTTP/3 | QUIC, and QPACK for the headers | |

Our own code means the protocol and the parsers. For the ciphers and curves we keep small, published implementations that run in constant
time, unless we can test ours as well. Each step has to pass the published test vectors, tests against other implementations such as
OpenSSL, and random damaged input before it is used.

## Decisions

| | why |
|---|---|
| WPA3 is in every build, so each needs micro-ecc | a network with only WPA3 would else be a surprise in the field. The curve is the same one as for TLS |
| the chip gets the password, not a finished key | the proof of WPA3 is made of the password for each join, and the chip comes back into the network alone |
| management frames are encrypted by the CPU | they are rare, and their nonce is not the one that the MAC makes for data |
| own TCP/IP, not lwIP | windows that come from one pool, no list of segments, less than half of the code |
| one pool, not one for each direction | what is free helps whoever needs it. Shares prevent that one blocks the other |
| blocks of 1600 bytes | one frame each. 2048 would only waste room, 4096 more than half |
| the chip keeps data until it is acknowledged | it cannot read the RAM of the Pico, and a busy program must not stop repeats |
| TLS in the chip, HTTP and MQTT on the Pico | keys and checks belong where the data is. The place of HTTP and MQTT is to be compared once this is stable |
| certificates are checked on the Pico, the handshake and the keys stay in the chip (decided 2027-01-02, being built) | a program must be able to decide about a server itself: its own certificates, a self-signed server, a pin, a list of refused keys. So the question has to go to the Pico anyway, and a second check in the chip would be the same work twice. Certificates are public, so nothing secret leaves the chip. The roots then lie in the Pico's flash, where they can be changed without new firmware. The program sets a callback; without one, a default of ours does what the chip did, with the same roots |
| the library keeps nothing across a restart; storing and reading back is the application's (decided 2027-01-02) | we provide calls, the application calls them: the time server, certificates and keys, roots, the Wi-Fi name and password all come in at run time. How and where an application keeps them is not our business, and we have no opinion about it. `pico/store` is a helper that an application may use for it, nothing in the library depends on it |
| one TLS of our own, without BearSSL (decided 2027-01-02, being built) | TLS 1.3 needs a handshake of our own, as BearSSL has none. Two implementations next to each other would do the same things twice: records, key derivation, hashes, the check of certificates. So one handshake speaks 1.3 and 1.2, with one record layer and one set of hashes, and DTLS uses the same. The maths of ciphers and curves stays published constant-time code; the protocol is ours |
| the vendor firmware is a yardstick only (2027-01-02) | the goal is our own firmware. Work on builds with the vendor firmware brought nothing for it. It is compared against, and it is the other side in tests |
| the radio does what the vendor firmware does: its power for each rate, channel and country, probe requests when it searches (2027-01-02) | limits of our own below that had no reason, and cost 8 to 11 dB of signal and slow searches. The vendor's tables are lists of facts and are checked in as a header |
| a look each 10 us, no microcode of our own | works, and was quick to build. It costs CPU time and sleep, see "Later" |
| the MAC gets what needs microseconds or is the same for each frame, the CPU keeps what is a decision | the MAC encrypts all frames and decrypts those for us. Planned as an experiment: a program of a few instructions in the PSM that wakes the CPU for a frame. Retries, ping and TCP stay with the CPU. See [stock-gaps.md](stock-gaps.md) |
| the standard headers stay | `stdint.h`, `stdbool.h` and `stddef.h` contain no code. Of the C library about 1 KB is in the program (measured: `strcmp()`, `memmove()`, `memcmp()` and smaller ones), and `memcpy()`, `memset()`, `printf()` and the division of 64 bits (`firmware/base/div64.c`) are our own |
| the program for the chip stays packed with LZMA, not DEFLATE | DEFLATE is 5.3 KB larger for the firmware with TLS and needs heap of the Pico; it would start 0.1 s sooner. Measured in [compression.md](compression.md#deflate-for-our-own-firmware-measured-lzma-stays) |
| no unpacker for gzip in HTTP (2027-01-02) | an unpacker on the Pico is worth its flash if it does two jobs, HTTP and the packed program for the chip. That one stays with LZMA, so DEFLATE would be a second unpacker for HTTP alone: 10 KB of flash, and 32 KB of RAM while it works. It was built and tested on a PC, and taken out: [compression.md](compression.md#gzip-for-http-built-then-taken-out) |
| the packer may take a minute, the unpacker stays as small and fast as it was | the build tries 2,152 settings of the encoder and two filters for each image and keeps the smallest; LZMA takes its contexts from the kind of a byte in Thumb code. The firmware with TLS packs to 59,092 bytes instead of 60,074, for 156 bytes more in the unpacker and 1 % more of its time (counted, not on a board). The codecs with mixed contexts would save 1.6 KB more after their larger unpacker, for more than twice the time: not built. [compression.md](compression.md#built-in-contexts-for-thumb-code-long-branches-steps-for-moved-words) |
| no update over the air | not wanted |
| Zigbee, Thread with Matter, SDR, and LoRa at 2.4 GHz later, each as a firmware of its own | wanted back, not now. They need the radio, but neither Wi-Fi nor our TCP/IP, so `firmware/radio` must stay usable alone. Their code is in the history, last in commit 284eb92 |
