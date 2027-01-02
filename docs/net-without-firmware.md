# The network stack without the vendor firmware

**The design as it is now is in [own-firmware.md](own-firmware.md).** This is the study it began with, and keeps the measurements,
what is missing for daily use, and the security.

A study: can the network stack in the chip run on the Wi-Fi client of
`wifi_bare`, an example of the [original](https://github.com/MakerClassCZ/cyw43-fun), which needs neither the vendor firmware nor its microcode? There is a
prototype behind the CMake option `CYW_NET_BARE`. What was measured and what is only expected is kept apart below.

## Answer

**It works, and it is worth keeping as an experiment, not as a replacement.** The prototype joins a WPA2 network and runs
the sockets with the same API. In seven rounds in turns with the normal version it was about as fast:
any difference is within the scatter.

- **Gained:** about 285 KB of free memory in the chip instead of 20, and 195 KB of flash (93 KB if both are packed). No
  vendor code runs on the Wi-Fi CPU, and we decide when a frame is sent and where a received one is put.
- **Lost:** much of what makes a normal Wi-Fi device: power saving, 802.11n with its aggregation, WPA3 and PMF,
  the access point, Bluetooth next to it, and somebody who keeps the radio within the law.
- **For efficiency the vendor firmware is the better one today**, see [Pipeline](#pipeline): it can sleep between beacons, and
  it can send more data in less time on air. What we could do better is memory and copies.

**For whom:** people who want to see or change all of the Wi-Fi, and devices of one's own that need much memory in the
chip or much flash, on mains power, next to an access point whose settings one controls. **Not** for products, batteries or
unknown networks. About 130 KB can be saved with the firmware too, with our own TCP/IP ([tcpip.md](tcpip.md)).

## What the prototype is

`-DCYW_NET_BARE=ON` builds the same sockets with the same API, without any vendor code for the Wi-Fi CPU in flash. (One
table of 462 numbers for tuning the radio still comes from the firmware file, see `tools/chan_tab.py`.)

| | runs on | |
|---|---|---|
| `firmware/radio/wmac.c` | chip, interrupt | looks every 10 us whether a frame is on air, takes and acknowledges it, and sends those that wait |
| `firmware/wifi/link.c` | chip, main loop | the places for received frames, numbers of the frames, between `join.c` and `net.c` or `tight.c` |
| `firmware/wifi/ccmp.c` | chip, main loop | the keys and the check for repeated frames; short frames with the AES in the ROM |
| `firmware/wifi/join.c`, `wpa.c` | chip, main loop | search, joining, coming back, the key messages, with the SHA-1 and AES of the ROM |
| `pico/sockets/wifi.c` | Pico | gives them the name and the key of the network |

Everything from `net.c` up is the same code. Once it has joined, the chip stays in the network, and comes back into it, without
the Pico. In the original's example they run on the Pico, with Mbed TLS.

## 1. Layers

What the network stack uses of the radio side, and what there is without the firmware:

| needed | with the firmware | without | state |
|---|---|---|---|
| send an Ethernet frame | `fw_packet_new()`, `fw_packet_send()`: queued | `mac_send()`: a queue of 8 frames, at most 8 tries or 0.5 s for each | there |
| receive one | `cyw_wifi_on_packet()` in an interrupt | `net_frame()` from the main loop | there |
| several senders, no room | the firmware has buffers of its own | no acknowledgement without room, so it comes again | there |
| link events | `CYW43_EV_LINK`, `CYW43_EV_PSK_SUP` in `wifi_vendor.c` | `join_link()` | there |
| join, leave | `cyw43_arch_wifi_connect_async()`, `cyw43_wifi_leave()` | `join_network()`, `join_leave()` | there, in the chip |
| key messages, new group keys | firmware | `wpa.c` | there, in the chip |
| key from the password | `firmware/wifi/key.c` | the same | there, in the chip |
| own address | from the chip's OTP | made from the board ID, locally administered | there. Reading the OTP: missing |
| multicast | a filter that the driver sets | all of the access point arrive, `wanted_group()` chooses | there |
| reasons why joining failed | events | too few, `EACCES` is a guess | missing |
| power saving | `cyw43_wifi_pm()` | | missing |
| access point, stations, signing off | ioctls in `addons/ap/ap.c` | | missing |
| LED and the other two pins | `cyw43_arch_gpio_put()` | `cyw_pin_out()`, in the chip and on the Pico | there, with another name |
| bus, locking, interrupts on the Pico | `pico_cyw43_arch_none`, `cyw_wifi` | `cyw_host`, no lock, one core | there. Programs that call `cyw43_arch_...()` themselves must change |
| Bluetooth next to it | the combined firmware arbitrates the antenna | only one of them has it | missing |
| ESP-NOW next to it | `addons/espnow` | the original has `espnow_bare`, a program of its own | missing |

The calls of the driver were all in `socket.c`. They are in `pico/sockets/wifi_vendor.c` now, and those of the firmware in the
chip in `firmware/vendor/link.c`. `net.c`, HTTP, MQTT, TLS, mDNS, ESPHome and HomeKit are untouched by the choice.

## 2. Timing

- **Deadline:** an acknowledgement must begin 10 us after the end of a frame, and the CPU has to prepare it while the frame is
  on air. The shortest frame that matters, an encrypted TCP acknowledgement at 54 Mb/s, needs its answer 42 us after it
  begins (calculated). The CPU must look at least about every 20 us to be ready in time.
- **The main loop cannot do that**: one step of TLS took 63 ms. So the prototype looks from a timer interrupt, every 10 us.
  Everything else, decryption of short frames too, is done in the main loop.
- **Locks:** what is left is lwIP's protection of its memory and `cyw_queue_push()`, which copies up to 1.5 KB. **Measured:** never
  more than 21 us between two looks, in all runs, with 1 MB each way and pings.
- **With long rounds (measured):** the main loop was blocked for 63 ms of every 126 ms. No frame was lost for want of room,
  all 600 pings came back and the longest gap between two looks stayed 21 us. 1 MB went at 370 KB/s to the board and 262
  from it, about half of the 739 and 552 without blocking. TLS itself has not run on the prototype.
- **The price:** while a frame for us is on air, the interrupt keeps the CPU to itself. Frames for others are left after their
  header. While one of ours is on air it only looks whether it is over.

## 3. Memory

Built for a Pico W with `tests/net` and the default sizes of each option set, sizes of the files:

| option set | chip, firmware | free for more | chip, without | free for more | flash, firmware | without | both packed |
|---|---:|---:|---:|---:|---:|---:|---:|
| sockets: 8, rings of 8 + 4 KB | 172 KB | about 20 KB | 220 KB | 285 KB | 355 KB | 160 KB | 239, 145 KB |
| HTTP, MQTT, TLS: 3 sockets, rings of 4 + 4 KB | 182 KB | about 10 KB | 231 KB | 274 KB | 421 KB | 226 KB | 284, 190 KB |
| HomeKit over Wi-Fi: 9 sockets, rings of 2 + 2 KB | 183 KB | about 10 KB | 227 KB | 278 KB | 410 KB | 215 KB | |

- "Free" is the rest of about 195 KB with the firmware and of 505 KB without, where the loader's limits are.
- The program itself is 45 to 49 KB larger: 12 KB each for the code of the radio and of CCMP and for 8 received frames, 8 KB for
  the queue to the Pico, which is gone since joining is in the chip, 8 KB of tables that the ROM wants, 4 KB for checksums.
- Flash: 195 KB less, 93 to 96 KB less if both are packed (`CYW_FIRMWARE_COMPRESSED`). Since joining
  is in the chip, the Pico's part needs no Mbed TLS for it, and the whole is another 33 KB smaller.

What fits, built but not run:

| | chip |
|---|---:|
| 16 sockets, rings of 8 + 8 KB, 15 packets | 394 KB |
| HTTP, MQTT and TLS with 4 connections, 8 sockets, rings of 16 + 8 KB, 15 packets | 488 KB |

With the firmware it is 8 sockets without TLS, or 2 TLS connections with 2 sockets and rings of 2 KB.

### Found on a full channel

- **RTS must be answered (measured).** The access point at home on channel 11 asks with RTS before it sends, as it loses frames there.
  The prototype did not answer with CTS, got nothing more, and was thrown out with reason 34. On the same board in turns:
  46 of 200 UDP packets came back without CTS, 400 of 400 with it.
- **Waiting is no try.** The first version counted 50 ms without a free channel as a try and gave up after 400 ms.
- **The AES unit needs a pause before the frame (measured, cause not known).** About 60 frames for each pause between its start and
  that of the frame. Acknowledged at the first try: 47 and 50 with 1 us, 25 and 19 with 2 us, 45 and 51 with 3 us, 53 and 48 with
  5 us; the first number with the pause before the frame is loaded, the second after it. In the run before, with a little less code
  in between, 1 and 2 us were bad and 3, 4, 6, 8 and 12 us good. The length of the frame made no difference, and no
  register shows it. `cyw_ccmp_send()` waits for 5 us.

### Reservations of others are not why our frames get lost

Each frame says for how long the channel stays reserved after it. We do not look at that. Counted on channel 11, for RTS and CTS of the right
length, 7 transfers of 1 MB: of the tries inside a reservation of others 29 % were not acknowledged (712 of 2421), of those outside 25 %
(800 of 3207). Respecting them would save at most 7 % of the failed tries, and take away nearly half of the time to send. So we do not.

### A choice of the rate that was not worth it

Tried: the sender counts which tries are acknowledged and takes the rate with the least time on air for a frame, with the repeats. Each 16th
frame tries another rate. 48 and 54 Mb/s had 8 dBm, all others 10. Against the fixed 24 Mb/s in turns in the same job, 1 MB in each
direction, at home on channel 11, where the access point was heard at -46 to -53 dBm:

| time on air of our frames, without acknowledgements | fixed 24 Mb/s | chosen |
|---|---:|---:|
| first version, board a, 1 MB from the board | 700, 689, 633, 629 ms | 795, 757, 421, 374 ms |
| second version, board b, 1 MB from the board | 597, 584, 569, 665, 725, 743 ms | 597, 747, 690, 698, 597, 700 ms |
| the same, 1 MB to the board | 120, 103, 112, 101, 99, 95 ms | 95, 97, 113, 120, 117, 98 ms |

The second version counted short and long frames apart and did not change at once after a few collisions. It was not better, so 24 Mb/s
stays. Acknowledged at the first try, board a on channel 6, -53 dBm:

| | 10 dBm | 8 dBm | 6 dBm |
|---|---:|---:|---:|
| 36 Mb/s, about 1550 bytes | 51 of 64 | 59 of 66 | 53 of 64 |
| 48 Mb/s | 1 of 64 | 46 of 66 | 55 of 64 |
| 54 Mb/s | 0 of 64 | 51 of 66 | 52 of 64 |

- So 10 dBm is too much for 48 and 54 Mb/s. With less, the higher rates work on a good channel: the 421 and 374 ms above came with 54 Mb/s.
- On board b about half of the frames at 36 Mb/s got lost and nearly all at 48 and 54, at a similar signal. Whether that is the board,
  its place or the channel is not known.
- TCP acknowledgements, about 90 bytes, got lost at 48 and 54 Mb/s at each power: 10 of 332 were acknowledged. Without encryption, from board
  to board, 80 to 87 of 100 arrived. So it has to do with the encryption or the access point; the cause is not known.

### Measured

(Before there was a queue for sending, and with joining on the Pico.) Two Pico W next to each other on channel 6. Board A was the access point (with the vendor firmware), board B had
in turns the prototype and the normal version, in the same hour. 7 rounds each, in 3 turns: 1 MB each way over TCP, and UDP
packets there and back. Median, and the range:

| | without firmware | with it |
|---|---:|---:|
| to the board | 739 KB/s, 653 to 878 | 823 KB/s, 578 to 1003 |
| from the board | 552 KB/s, 288 to 595 | 592 KB/s, 204 to 651 |
| 64 bytes there and back, median of the medians | 2.5 ms | 3.2 ms |
| 1400 bytes | 6.6 ms | 7.5 ms |
| 95 % of them within | 14 and 18 ms | 12 and 19 ms |
| packets that came back | 1400 of 1400 | 1400 of 1400 |
| joining, the second time | 2.7 s | 1.5 to 1.6 s |
| a wrong password | `EACCES` | `EACCES` |
| free in the chip | about 285 KB | about 20 KB |

- Speed: no difference that these numbers could prove. Round trips of small packets were shorter without the firmware in
  all 7 rounds, by 0.7 ms.
- Only one access point, at a distance of some centimetres, was tried. Long runs, weak signals and several clients were
  not tried. New keys were, later: 44 for the group and 27 for the pair, one each second, all answered, with lwIP and with our TCP/IP.
  Of 300 UDP packets each that went there and back meanwhile, 300 and 297 came back.
- **The home network**, a mixed one of WPA and WPA2: joined since `tkip.c` is there, with an address from DHCP. Before, it was refused.

## 4. What is missing for daily use

Effort in days of work for one person who knows this code, a guess. "Forbids" = without it the option should not be
offered for normal use.

| | today | effort | risk | |
|---|---|---:|---|---|
| mixed mode of WPA and WPA2 | **done**: `tkip.c` reads the frames to everybody. TKIP is never used for sending, nor accepted for frames to us alone | | TKIP is weak: somebody near can forge single broadcasts. After two forgeries its key is off | |
| reconnecting | **done**: searches again after 5 s without a beacon or after a goodbye, in the chip | | | |
| roaming | none: stays until the signal is lost | 3 | medium: looking at other channels while connected | later |
| PMF | refused if required | 4 | medium: AES-CMAC, SHA-256 keys, SA Query. Software only | later; WPA3 needs it |
| open networks | refused | 0.5 | low | later |
| WPA3 | none | 8 | high: SAE with P-256 in constant time, in slices | later. Networks with only WPA3 stay out |
| 802.11n | none: no MCS, no aggregation, no QoS | 20 or more | high: how the PHY sends HT frames is not known here | later. Routers set to "n only" or newer refuse the client |
| rate control | starts each frame at 24 Mb/s, after 4 tries 6, then 1 | 2 | low. Tried, no gain near the access point; at the edge of the range not tried | **forbids**: a weak link loses 4 tries of each frame |
| power saving | the receiver is always on | 8 | high: sleep between beacons, wake-up of the radio, clocks | later. Forbids battery devices |
| temperature | the oscillator is calibrated when the radio is tuned, the zero once at the start | 3 | medium: needs tests with cold and heat; 3 h 50 min at room temperature is all there is | **forbids** |
| region and transmit power | see below | 2, and a laboratory | high: law, not technology | **forbids products** |
| Bluetooth next to it | one antenna, nobody shares it out | 15 or more | high | the normal version has it |
| access point | none | 10 | medium: beacons on time, one key for each device, buffers for those that sleep | the normal version has it |
| receiving while sending | **done**: a queue that the interrupt works off | | | |

### Nobody keeps the limits for the radio

The vendor firmware has a table of countries with their channels and the highest power for each rate, and measures its
power. Without it **nobody takes care of that**. What `wifi_bare` and the prototype do: channels 1 to 13 and only the one of
the access point, a fixed 10 dBm, 1, 6 and 24 Mb/s, and they wait for a free channel. Nothing checks the real power at the
antenna, the spectrum, or that channels 12 and 13 are allowed where the board is. The radio certificates of the
Pico W were given for the module with the vendor's firmware; a program without it is not covered by them. Whoever
sells or installs such a device has to get that himself.

## 5. Security

What holds now, by reading the code and by `tests/ccmp_native.py` (the frames are made by another implementation):

- Frames that were changed, repeated or encrypted with another key do not get to lwIP; frames without encryption never do.
  Pieces of frames and frames with several packets in one are not accepted, which were the ways in of FragAttacks.
- The same key a second time does not start the numbers again (the KRACK attack); messages 3 of the key exchange are checked
  for their counter, and the check value is compared in constant time.
- All numbers for sending come from one place in the chip. A frame that waits keeps the key with which it got its number.
- `tests/wpa_native.py` runs the key exchange against an access point written in Python, also with changed, old and forged messages.

Open, and to be reviewed by somebody else before daily use:

- **Forged management frames.** Anybody near can end the connection with a forged goodbye, as with every client without PMF.
  Worse than with the firmware: a forged beacon with an older clock also ends it, because `join.c` takes that for a
  restart of the access point.
- **Keys**: that of the network goes over the bus to the chip in the clear. `radio_leave()` wipes it there, and those of the
  frames; a frame that still waits keeps its own copy until it is sent. Coming back by itself needs the key of the network, so
  losing the network does not wipe it. The registers of the AES in the MAC keep the key of the last frame, until another one is sent.
- **Random numbers** for the key exchange are the HMAC-SHA1 of a counter, with a key from `cyw_random()` at each start, see
  [protocols.md](protocols.md).
- **AES in the ROM** uses tables, and its time depends on the data. The firmware uses hardware.
- **The parsers** for beacons, the answers to join and the key messages take bytes from strangers. `tests/join_native.py` gives
  them short and random ones.
- **The key for broadcasts** is known to everybody who has joined. With it a neighbour can make a frame to everybody that carries a
  packet with our own address, past an access point that keeps its clients apart. Our TCP and ICMP do not take such a packet, UDP
  does: so an answer of DNS, DHCP or SNTP can come that way too, and has to have the right ports and numbers as always.
- **TKIP for broadcasts** is as weak as with every client of such a network. Message 3 of the keys must repeat the security
  element of the beacon, so a forged beacon cannot make us take TKIP where the network has AES. Failures are not reported to the
  access point, as IEEE 802.11 wants: the known attacks use this report.

## Pipeline

How a packet goes through the chip today is in [own-firmware.md](own-firmware.md). This part compares it with the vendor firmware and
says what more control over the radio could give. Efficiency counts more here than top speed: short time on air, few repeated
frames, and a CPU that sleeps. **Measured** is marked; everything else is calculated or estimated.

**What can overlap:** the DMA, the bus to the Pico and the next frame on air do not need the CPU, so they can all run at
once. What prevents it is that the CPU follows each received frame from its beginning to its end. Were it only called at the end,
TCP/IP or TLS could work on the last frame while the next one arrives. At 24 Mb/s on air and 4 MB/s on the bus, the
radio is the slowest step, then the bus. The CPU need not be one.

**The limit without aggregation:** each frame costs a pause of 28 us, 68 us of backoff on average, 20 us of preamble and the
acknowledgement, whatever the rate. With 1460 bytes of data in a frame of 1552:

| | one frame with all this | at most | TCP, one acknowledgement for two segments |
|---|---:|---:|---:|
| sending at 24 Mb/s | 686 us | 2080 KB/s | 1820 KB/s |
| receiving at 54 Mb/s | 414 us | 3450 KB/s | 2740 KB/s |

### Efficiency compared

| | without firmware | with it |
|---|---|---|
| time on air to send 1 MB | 450 ms (calculated), plus the repeated frames | the same at 24 Mb/s. With 802.11n at 65 Mb/s and 10 frames in one about 145 ms (calculated). What it does in our runs was not measured |
| transmissions to send 1 MB | **834 to 935 (measured)**; 719 segments are the least | not known: the firmware's counters were not read |
| received twice, as our answer got lost | **about 2 % (measured)**, 175 of 9614 | not known |
| TCP acknowledgements to receive 1 MB | **600 to 642 transmissions (measured)**. 360 would do | the same lwIP, so probably as many |
| CPU of the chip, for the radio alone | **11 % with little traffic, 32 to 35 % while receiving 1 MB, 30 to 32 % while sending (measured)**, on a full channel. 15, 45 to 49 and 34 to 37 % on the same board in turns when the CPU waited for each frame | not measured. The PSM acknowledges by itself |
| CPU and receiver asleep between beacons | no, neither | yes: the version with it switches power saving on with a wake time of 200 ms after the last packet |
| AES | hardware for all that is sent and for received frames to us above 512 bytes, else software | hardware |
| aggregation | none | yes, if the access point has 802.11n |
| slow rates for a weak link | 24, 6, 1 Mb/s, always from the top | follows the link |

**Plainly: for power and air time the normal version is ahead**, and will stay so until we have sleep and 802.11n. Without
firmware only our share could become smaller: fewer acknowledgements of TCP (they come from our small windows, and can be had with the
firmware too), fewer copies, and fewer wake-ups.

**Can hardware replace the look every 10 us?** Two ways, neither tried:

- The DMA of the MAC has interrupts of its own (public in the Linux driver brcmsmac). They come when a frame is in
  RAM, too late for the acknowledgement, but right for all that follows.
- The PSM can wait for the start of a frame, check the address and send the acknowledgement within its 10 us, as the vendor's
  microcode does. Then the CPU is needed only once for each frame, after its end. The vendor's microcode wakes the CPU by writing the MAC's
  interrupt status at spr042 and spr043 (read in its code). That a program of ours can do the same, and with which interrupt number of the CPU,
  is still to be tried: [stock-gaps.md](stock-gaps.md#4-acknowledgement-in-the-psm).

**Sleeping between beacons** is possible in principle. The client tells the access point that it sleeps, wakes for a beacon every 102 ms
and reads there whether something waits for it. 3 ms of each 102 would be 3 % of the time. A clock that runs on meanwhile is there: the vendor's
microcode uses `PMU_TIMER` and measures it against the crystal before each sleep. Missing: turning the receiver off and on without a new
calibration, and telling the access point. The time to turn the radio on is not known and decides what it is worth. See
[stock-gaps.md](stock-gaps.md#2-sleep-between-beacons).

### AES without the firmware

**Yes, the hardware for CCMP can be used, and it is**: `firmware/radio/cyw_ccmp.c` drives it, and the registers are in
[registers.md](registers.md) (`MAC_CRYPTO`, `MAC_KEY`, `MAC_AES_...`). It works on a frame on its way to or from the radio, and takes no
time of the CPU. What limits it:

- It is not a unit for memory to memory, so TLS cannot use it.
- Received frames must go to RAM by DMA. It has to begin after 54 bytes and before the end of the frame. That works for all packets
  of TCP/IP: of 1513 frames, most of about 100 bytes, 1511 were good, none was missing.
  But with it links went deaf after some MB, so our firmware does not do it now: see the state in [own-firmware.md](own-firmware.md).
- It checks neither repeated numbers nor makes new ones. `ccmp.c` does.
- It knows a header of 24 bytes only. The two more of QoS, and so 802.11n, need another setting, which is not known.

## 6. Steps

Each can be tested alone, and the work can stop after each.

1. **Done, the prototype:** frames and their encryption in the chip, an interrupt for the radio, keys from the Pico.
2. **Done:** broadcasts with TKIP, so that it gets into mixed networks. Now one board and a home network are enough for most tests.
3. **Done:** a queue for sending, and the DMA writes each long frame where TCP/IP reads it.
4. **Done:** joining and keys in the chip.
5. The calibrations repeated with the temperature. Test: days, at the edge of the range, warm and cold.
6. PMF, then WPA3.
7. Only if somebody needs it: power saving, 802.11n, access point.

The acknowledgements can go to the PSM at any time after 3, see [psm.md](psm.md); it would take the radio's 10 us
off the CPU altogether.
