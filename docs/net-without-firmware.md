# The network stack without the vendor firmware

**The design as it is now is in [own-firmware.md](own-firmware.md).** This is the study it began with, and keeps the measurements,
what is missing for daily use, and the security.

A study: can the network stack in the chip ([the sockets](api.md)) run on the Wi-Fi client of
`examples/wifi_bare` of the [original](https://github.com/MakerClassCZ/cyw43-fun), which needs neither the vendor firmware nor its microcode? There is a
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
unknown networks. About 130 KB (calculated) can be saved with the firmware too, with the packet pool of
`docs/tcpip.md`. That comes first, as it helps everybody, and its interface fits here as well.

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
the Pico. In the original's `wifi_bare` the last three run on the Pico instead, with Mbed TLS.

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
| access point, stations, signing off | ioctls in `ap/ap.c` | | missing |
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
  the queue to the Pico, 8 KB of tables that the ROM wants, 4 KB for checksums. 15 KB of that can go away: the received frames
  can be lwIP's buffers, and the queue to the Pico ends when joining is in the chip.
- Flash: 195 KB less, 93 to 96 KB less if both are packed (`CYW_FIRMWARE_COMPRESSED`). The Pico's part has become larger by
  Mbed TLS and joining, about 30 KB. That goes away too when the keys are made in the chip.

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
- Only one access point, at a distance of some centimetres, was tried. Long runs, weak signals, several clients and new group
  keys were not tried with the prototype; `wifi_bare` itself has done the last, see its README.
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
| rate control | starts each frame at 24 Mb/s, after 4 tries 6, then 1 | 2 | low | **forbids**: a weak link loses 4 tries of each frame |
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
- **Keys**: that of the network goes over the bus to the chip in the clear. Nothing wipes it there, nor those of the frames,
  when the network is left.
- **Random numbers** for the key exchange are the HMAC-SHA1 of a counter, with a key from `pico_rand` at each start. They go over
  the air in the clear and only must not repeat, so the weakness that [protocols.md](protocols.md) sees in `pico_rand`
  matters less here than for TLS.
- **AES in the ROM** uses tables, and its time depends on the data. The firmware uses hardware.
- **The parsers** for beacons, the answers to join and the key messages take bytes from strangers. They need a fuzz test.
- **TKIP for broadcasts** is as weak as with every client of such a network. Message 3 of the keys must repeat the security
  element of the beacon, so a forged beacon cannot make us take TKIP where the network has AES. Failures are not reported to the
  access point, as IEEE 802.11 wants: the known attacks use this report.

## Pipeline

What control over the radio would give. Efficiency counts more here than top speed: short time on air, few repeated frames, and
a CPU that sleeps. **Measured** is marked; everything else is
calculated or estimated, with 1460 bytes of data in a frame of 1552.

### Receiving

Today a packet is copied three times by the CPU before the Pico reads it:

| step | who | time for 1460 bytes | needed? |
|---|---|---:|---|
| frame from the air, decrypted on the way | MAC | 258 us at 54 Mb/s, 546 at 24 | yes. The CPU waits all that time |
| MAC to RAM | DMA | 12 us (from `cyw_rx.h`) | yes |
| buffer of the DMA to the queue | CPU, interrupt | 10 to 20 us | **no**: each descriptor of the DMA can have a packet of its own |
| queue to lwIP's packet | CPU | 10 to 20 us | **no**: the packet can be lent |
| TCP/IP with checksum | CPU | not known | partly |
| lwIP's packet to the socket's ring | CPU | 10 to 20 us | **no**, if the Pico reads from the packet |
| RAM to the Pico | the Pico's DMA over the bus | about 370 us at 4 MB/s | yes |

With the vendor firmware the last two copies are the same, and the first does not exist: its DMA writes into a pool of packets.

**One buffer all the way** is possible. The DMA has 16 descriptors, which all point to the same buffer today. With a packet
behind each of them, the frame stays where the DMA puts it:

- **CCMP:** nothing to do for the CPU, the MAC has done it. Short frames come through the shared memory, are written
  straight to their packet and opened in place by software: 10 blocks of AES, 125 us, for a TCP acknowledgement, and 0.8 ms for
  480 bytes. That is more than all copies together.
- **TCP and TLS** read and decrypt in place. The Pico reads from the packet, and only then it goes back to the DMA.

**What can overlap:** the DMA, the bus to the Pico and the next frame on air do not need the CPU, so they can all run at
once. What prevents it is that the CPU follows each frame from its beginning to its end. Were it only called at the end,
TCP/IP or TLS could work on the last frame while the next one arrives. At 24 Mb/s on air and 4 MB/s on the bus, the
radio is the slowest step, then the bus. The CPU need not be one.

### Sending

Now: lwIP's packet is put together as a frame, copied, moved word by word to the memory of the transmitter for each
try, and then the CPU waits for a free channel, the frame and its acknowledgement.

**The queue needs:** a few places for finished frames; a state for the one that is on its way (waits for the channel, on air, waits
for the acknowledgement, pause before the next try), moved on by the interrupt; the number of CCMP given when the frame enters the
queue, never again for other content; `link_out()` that returns at once and says when the queue is full; and frames of the Pico
in the same queue. The transmitter's memory is separate from that of received frames, so the next frame could wait there
already. Whether it can be written while another one is on air has to be tried.

**The limit without aggregation:** each frame costs a pause of 28 us, 68 us of backoff on average, 20 us of preamble and the
acknowledgement, whatever the rate.

| | one frame with all this | at most | TCP, one acknowledgement for two segments |
|---|---:|---:|---:|
| sending at 24 Mb/s | 686 us | 2080 KB/s | 1820 KB/s |
| receiving at 54 Mb/s | 414 us | 3450 KB/s | 2740 KB/s |

Today it is 552 KB/s, a third of that. The queue removes the waiting of the main loop, not that of the radio. My guess is 1000 to
1300 KB/s with rings that are large enough; that would have to be measured.

### Efficiency compared

| | without firmware | with it |
|---|---|---|
| time on air to send 1 MB | 450 ms (calculated), plus the repeated frames | the same at 24 Mb/s. With 802.11n at 65 Mb/s and 10 frames in one about 145 ms (calculated). What it does in our runs was not measured |
| transmissions to send 1 MB | **834 to 935 (measured)**; 719 segments are the least | not known: the firmware's counters were not read |
| received twice, as our answer got lost | **about 2 % (measured)**, 175 of 9614 | not known |
| TCP acknowledgements to receive 1 MB | **600 to 642 transmissions (measured)**. 360 would do | the same lwIP, so probably as many |
| CPU of the chip, for the radio alone | **13 to 16 % with little traffic, 27 to 34 % while receiving 1 MB, 4 to 7 % while sending (measured)**. Waiting in the main loop while it sends is not in the last | not measured. The PSM acknowledges by itself |
| CPU and receiver asleep between beacons | no, neither | yes: the vendor version switches power saving on with a wake time of 200 ms after the last packet |
| AES | hardware for all that is sent and for received frames above 512 bytes, else software | hardware |
| aggregation | none | yes, if the access point has 802.11n |
| slow rates for a weak link | 24, 6, 1 Mb/s, always from the top | follows the link |

**Plainly: for power and air time the normal version is ahead**, and will stay so until we have sleep and 802.11n. Without
firmware only our share could become smaller: fewer acknowledgements of TCP (they come from our small windows, and can be had with the
firmware too), fewer copies, and fewer wake-ups.

**Can hardware replace the look every 10 us?** Two ways, neither tried:

- The DMA of the MAC has interrupts of its own (public in the Linux driver brcmsmac). They come when a frame is in
  RAM, too late for the acknowledgement, but right for all that follows.
- The PSM can wait for the start of a frame, check the address and send the acknowledgement within its 10 us, as the vendor's
  microcode does. Then the CPU is needed only once for each frame, after its end. Whether a PSM program of ours can wake the CPU is
  open: [psm.md](psm.md) knows no way yet. **The experiment:** a PSM program that waits for a received frame and then sets the MAC's
  interrupt status (again as in brcmsmac), and a handler on each interrupt number of the CPU that tells if it was called.

**Sleeping between beacons** is possible in principle. The client tells the access point that it sleeps, wakes for a beacon every 102 ms
and reads there whether something waits for it. 3 ms of each 102 would be 3 % of the time. Missing for it: a clock
that runs on while the CPU sleeps, turning the receiver off and on without a new calibration, and the polls for waiting packets. The
time to turn the radio on is not known and decides what it is worth.

### AES without the firmware

**Yes, the hardware for CCMP can be used, and it is**: `firmware/radio/cyw_ccmp.c` drives it, and the registers are in
[registers.md](registers.md) (`MAC_CRYPTO`, `MAC_KEY`, `MAC_AES_...`). It works on a frame on its way to or from the radio, and takes no
time of the CPU. What limits it:

- It is not a unit for memory to memory, so TLS cannot use it.
- Received frames must go to RAM by DMA, and ours do that only above 512 bytes. Whether shorter ones can is open.
  **The experiment:** pass encrypted frames of 100 to 500 bytes to `cyw_ccmp_go_on()` and count how many arrive with `MAC_CRYPTO_WRONG`
  clear. The time is short: it must be called after 54 bytes have arrived and before the end.
- It checks neither repeated numbers nor makes new ones. `ccmp.c` does.
- It knows a header of 24 bytes only. The two more of QoS, and so 802.11n, need another setting, which is not known.

### With the packet pool of tcpip.md

(`docs/tcpip.md` and `tcpip/`, in the branch `chip-sockets-tight`, not used by anything yet.)

**`tip_input()` can take our frames without a copy**, and fits better here than with the firmware, where it is open how many packets it can
lend. Here all packets are ours. The interface exists on both sides:

| | |
|---|---|
| `mac_place()` of `wmac.c` | gives the next free packet to the DMA, or none: then the frame is not acknowledged and comes again |
| `mac_take()` | the packet is complete; only its address goes into the queue |
| `tip_input(net, frame, bytes, room, packet)` | `frame` is the Ethernet header, which `link.c` writes over the end of the Wi-Fi header |
| `tip_packet_free(packet)` | back to the DMA |
| `tip_frame_new()`, `tip_frame_send()` | a place of the queue for sending, with the Wi-Fi header already in front |

- The start fits: `tip_input()` wants the Ethernet header 2 bytes before a multiple of 4. The DMA puts the frame at byte 44 of its
  buffer, so that header begins at byte 70.
- A packet takes 1.6 KB. 24 of them are 38 KB, and then rings, lwIP's packets and the queue of the prototype can go.
- To change: `cyw_rx.c` needs a packet for each descriptor instead of one room for all, and must take them back in order.
  That is the only new piece of hardware use, and the first thing to try.

## 6. Steps

Each can be tested alone, and the work can stop after each.

1. **Done, the prototype:** frames and their encryption in the chip, an interrupt for the radio, keys from the Pico.
2. **Done:** broadcasts with TKIP, so that it gets into mixed networks. Now one board and a home network are enough for most tests.
3. One buffer all the way and a queue for sending, see [Pipeline](#pipeline): the main loop does not wait for the air any more. Test: speed in both
   directions at once, `longest_us` of the main loop.
4. Joining and keys into the chip, with the SHA-1 of `wpa_key.c`, the AES of the ROM and the random numbers of TLS. Mbed TLS
   and the queue to the Pico go away. Test: a Pico that sleeps for an hour, with group keys every minute.
5. Rate control, and the calibrations repeated with the temperature. Test: days, at the edge of the range, warm and cold.
6. PMF, then WPA3.
7. Only if somebody needs it: power saving, 802.11n, access point.

The acknowledgements can go to the PSM at any time after 3, see [psm.md](psm.md); it would take the radio's 10 us
off the CPU altogether.
