# Where the vendor firmware is still ahead

What the vendor ("stock") firmware does better than [our own](own-firmware.md) on the radio side, what the difference costs, and what to do
about it. A study of 2027-01-01 with recommendations. Nothing of it is built, and no board was used for it, except for point 5.

How sure something is: **measured** on a board, **calculated**, **code** = read in the vendor's program or microcode (version 7.95.49, addresses
are given, `L0AA5` is an instruction of the microcode as in [vendor-firmware-wifi.md](vendor-firmware-wifi.md)), **public** = from the Linux driver
brcmsmac, **names** = only strings in the firmware, which prove little, **guess**.

## The order

| | what | now? | why there |
|---|---|---|---|
| 1 | [Rules of the air](#1-rules-of-the-air): the time we reserve, the time others reserve, the rate of our answers | **now** | 16 to 30 % of our data frames go out again (measured), we ignore reservations, and it is a few lines |
| 2 | [Sleep between beacons](#2-sleep-between-beacons), first with the clocks on | **done**, with the clocks on | the largest saving of all, and it needs no PSM program |
| 3 | [Calibration with the temperature](#3-calibration-with-the-temperature) | **now** | small, and without it nobody knows what happens after hours |
| 4 | [PSM wakes the CPU for a frame](#4-acknowledgement-in-the-psm), then the acknowledgement in the PSM | experiment now, the rest after 2 | helps only while data flows. The experiment is small and answers an open question |
| 5a | [48 and 54 Mb/s without losses](#5-80211n-with-aggregation) | **in work** | our sender loses more of them than the vendor's, our receiver is good (measured). Half the time on air of 24 Mb/s, for old and new rates alike, so it comes before aggregation |
| 5b | [802.11n with aggregation](#5-80211n-with-aggregation) | after 5a | another fifth to a quarter less time on air for bulk (calculated), much more for small packets |
| 6 | Sleep with the clocks off | after 2 | saves more, but only 2 shows if it is worth it |
| 7 | [Protected management frames, WPA3](#7-security-of-joining) | **done** | open networks are still missing |
| 8 | [Choice of the rate](#8-choice-of-the-rate) | later, at the edge of the range | tried near the access point, no gain (measured) |
| 9 | [Roaming](#9-roaming) | **done** on the PC | boards next |
| 10 | [Bluetooth next to Wi-Fi](#10-bluetooth-next-to-wi-fi) | **done** the easy way: Bluetooth has the antenna while Wi-Fi sleeps | giving way during transfers needs the signals between the radios |
| 11 | [Access point](#11-access-point) | later | low priority, and it wants 4 first |
| | [Channel access and retries in the PSM](#channel-access-and-retries-in-the-psm) | never for itself | the hardware does the waiting already |
| | [Country limits](#country-limits-and-power) | no change | stays as it is |

[Counters](#counters) come along with 1, as they decide if it helped.

### Acknowledge in the PSM first?

The idea was: first the acknowledgement in the PSM, then channel access and retries, then sleep. **The evidence is for another order.**

- **Sleep does not need it.** While the receiver is off nothing can come, so nobody has to look each 10 us. The timer is stopped for that time.
- **After sleep little is left to save when idle.** The looks take 13 to 16 % of the CPU with little traffic (measured). If the radio is awake
  for 5 % of the time, that is below 1 % (calculated).
- **It does not save time on air**, except where an answer now comes too late.
- **What it is good for** is the time while data flows: 27 to 34 % of the CPU when receiving (measured), which TLS could use. And an
  access point, or a Block Ack if the CPU turns out to be too slow for it.
- **An interrupt for each frame without any PSM code does not work for the acknowledgement** (public, code): the hardware's own interrupts
  come from the DMA, after the frame, or from timers and errors. None is known that comes when a frame begins. But a PSM program of some ten instructions can
  be the missing bell, and all decisions stay in `wmac.c`. That is the first step of 4.

## 1. Rules of the air

**The fields.** Each frame says in its header how long the channel stays reserved after it ("Duration"). Who hears it keeps quiet for
so long (NAV), also if he cannot hear the other side.

**Stock.**
- Keeps quiet for the reserved time of others (code): for a frame that is not for us the microcode takes the 15 bits of the duration
  and writes them to the NAV of the MAC (`L0AA5`; 0x1800170C, control 0x18001700, state 0x18001702, the last two names public). After an RTS
  it has another way to end it early (`L0C38`). So the hardware counts, but the microcode has to load it. Without a program nobody does.
- Answers at a rate from the list that the access point wants (code for the table, public for how it is filled: the highest
  basic rate that is not above that of the frame).
- Fills in the duration for the rate it sends at (not read; the public driver does).

**We.**
- `head()` in `firmware/wifi/join.c` writes 314 us into each frame: right for an answer at 1 Mb/s. At 24 Mb/s the answer takes 38 us with its
  pause, or 54 us if it comes at 6 Mb/s.
- `hear()` in `firmware/radio/wmac.c` does not read the duration of others. We may send into an exchange whose other half we do not hear.
- `load_answer()` answers at 6 Mb/s (44 us), or 1 Mb/s. The access point reserves the time for the rate it expects, 28 us if 24 Mb/s is a basic rate.
- After a frame without an answer `turn()` waits 250 us. That is right for 1 Mb/s; an answer by OFDM is there after about 50 us.

**Cost.**

| | for 1 MB |
|---|---|
| frames sent again | 834 to 935 instead of 719 (measured), so 62 to 117 ms on air at 24 Mb/s (calculated, 540 us each). How many because of NAV: not known |
| the channel reserved for nothing | 260 or 276 us for each frame, 217 to 258 ms when sending (calculated). Our own frames take 450 |
| answers at 6 instead of 24 Mb/s | 16 us each, 12 ms when receiving (calculated) |
| waiting for answers that do not come | about 200 us each, 23 to 43 ms when sending (calculated). Not on air, but it is delay |

The reservation hurts only others in the same network and its neighbours, and may even help us, as nobody gets in between. It is wrong all the same.

**Takes.** Three small changes, no new memory. The duration depends on the rate, so `go()` has to set it with each try, next to the bit for "again". It is not
part of what CCMP protects. The list of basic rates is in the beacon. NAV first in software: remember until when, and do not call `go()`
before. The registers of the hardware can come later. To find out: bit 15 of the field is not a time (PS-Poll); a damaged frame must
not count, but `hear()` leaves the frames of others before their checksum. The PHY stays at the same power and the same rates for data.

**Recommendation: now.** It is the only point here where we disturb others, and it aims at our largest known waste.

**Experiment.** See [the first experiment](#the-first-experiment).

## 2. Sleep between beacons

**Stock.**
- Tells the access point with an empty frame that it sleeps or is awake (code, 0x832884). In the mode that pico-sdk uses (PM2) it does not fetch
  packets one by one: when a beacon says that something waits, it reports itself as awake (code, 0x85E99C calls 0x85E208) and gets all at full speed. After
  200 ms without traffic it sleeps again (public, cyw43-driver).
- **The microcode does the deep sleep, not the CPU** (code, `L0F2A` to `L1060`). It looks for the next time at which something must happen, and only if
  that is far enough away it saves the clocks, switches off the PLL of the PHY and naps.
- Its clock while asleep is the slow oscillator (code). Before, it counts that against the crystal; after, it reads how many slow ticks
  have passed (0x18000614, `PMU_TIMER`), multiplies, and adds the result to the microseconds of the MAC. So the +-30 % of this oscillator do not matter.
  The registers at 0x180016A0 to 0x180016B0 belong to it: control, wake-up time, delay for the crystal, calibration (public names, "slow clock").
- It wakes 300 us before the time, or 2400 us, chosen by a value of the chip (code, 0x84D3C8). Which one holds here is not known.
- Price: about 1 of 10 broadcasts got lost (measured, [api.md](api.md)).

**We.** The first of the two steps below is done: the receiver sleeps between beacons, see [own-firmware.md](own-firmware.md). The clocks stay on, and `look()` runs
each 10 us. What follows was written before.

Measured for it, 300 beacons each, the receiver on so long before the time at which they usually come: with 0.1 ms 215 were heard, with 0.3 ms 299, with
1 ms 297, always on 295 and 291. Switching it on takes 73 cycles, and no calibration was needed. This access point announces broadcasts after 30 to 44 % of its
beacons, and each is a DTIM beacon. Staying on for them doubles the time awake, from 4 to 10 %: likely one reason why the vendor firmware is awake so much.

**Cost.** Measured 2027-01-01 with a USB meter that somebody read by eye, a whole Pico W with `tests/net`, joined at home and idle, our TCP/IP
in each:

| | W | readings |
|---|---:|---|
| Wi-Fi off or not started yet | about 0.30 | 0.28 to 0.34, while it was programmed or started |
| vendor firmware with its power saving (PM2, 200 ms) | 0.51 | 15 in two rounds, jumps between 0.42 and 0.58 |
| vendor firmware without it | 0.56 | 3, steady |
| **our firmware** | **0.58** | 7, steady |
| ours, sending and receiving 1 MB at 215 to 250 KB/s | about 0.67 | 3 |

- So ours takes nearly as much when it waits as when it works, and the look each 10 us costs at most 0.02 W of it: **the receiver is the cost**.
- Asleep the vendor firmware is at about 0.42, but it is awake for over half of the time here. If ours slept whenever nothing is to do, 0.15 W
  or more could be saved (calculated from these numbers). Why the vendor firmware is awake so much is open: broadcasts of the network, or its 200 ms.
- The RP2040 is in these numbers too. It now sleeps while a program waits in our calls ([tcpip.md](tcpip.md#sleeping)); what that takes off
  the rows of our firmware is not measured yet.
- The Pico and the meter are not exact: compare the rows, do not take them as absolute. Awake
time if each beacon is heard: 1.3 to 6.3 ms of 102, 1 to 6 % (calculated: 0.3 or 2.4 ms before, a beacon of 300 bytes with 0.4 ms at 6 Mb/s or 2.6 at 1, and
0.5 to 1.5 ms because beacons come late on a full channel).

**Takes.** In two steps, as they have different risks.

- *Clocks on (point 2).* Empty frame with the bit for sleep (0x10 in the second byte); stop the timer; receiver off with `ROM_RX_OFF`, as `cyw_radio_start()` already uses;
  one timer until shortly before the beacon; receiver on; read the TIM. Something for us: empty frame without the bit, stay awake
  until 200 ms are quiet. After each DTIM beacon stay awake for the broadcasts, until one comes without the bit "more". Time of
  the beacons: the clock and the interval in them. About 150 lines in `join.c` and `wmac.c`, no memory.
- *Clocks off (point 6).* PLL of the PHY off, `CC_CLOCK.REQ` off, calibrated `PMU_TIMER`. To find out first: what wakes the CPU then. `SysTick` and `cyw_cycles()` stand still,
  so all times in TCP have to be set forward.

Risks: an access point drops packets if we sleep without having told it, so the bit counts only after the empty frame was acknowledged. A packet
from outside may wait for up to 102 ms, as with stock. The bus must still reach the RAM of the chip.

**Recommendation: now**, clocks on. It needs nothing from point 4. After step one, measure with the
meter again: it says if step two is worth it.

**Experiment.** One board at home, a build that does only this after joining: receiver off, on again `lead` before the beacon, 300 beacons each for
a lead of 0.3, 1, 2 and 5 ms. Count the beacons heard and their strength against 300 with the receiver on. Good: with one of these leads no
more are missing than without sleep. If the strength falls or beacons are missing at 5 ms too, the receiver needs a calibration after switching on, and that time decides. Then, with the empty frames,
100 pings from the PC, one each second: all must come back.

## 3. Calibration with the temperature

**Stock.** This is more than names (code):
- At each calibration it notes the temperature (0xF9C4) and does among others the same `ROM_DC_CAL` as we do at the start.
- A check at 0xFB12 asks for a new one when the temperature has changed by the limit since then. Without another value in the board's table, and that of pico-sdk has none,
  the limit is **20** (setting `phycal_tempdelta`), in the degrees that the sensor function gives, and there is none by time alone (`cal_period`, 0). What the chip's own memory (OTP) says was not looked at.
- It also sends less when the chip is hot: a check in the watchdog (0x1208C) lowers the share of time for sending in steps (0x11F4A).
- Power by feedback (TSSI): names.

**We.** `cyw_radio_start()` calibrates the zero once, `cyw_radio_tune()` the oscillator when the channel changes. So after joining nothing happens any more.
`cyw_radio_temperature()` exists and takes 0.13 ms, nobody calls it in `firmware/wifi`.

**Cost.** Not known. 3 h 50 min at room temperature went well (measured). Sending at full power heats the chip by 21 degrees in 2 s (measured), so 20 degrees are not rare.

**Takes.** Read the sensor each 10 s in the main loop. At 20 degrees since the last time: tune to the same channel again and repeat the zero, under `take_radio()` as in
`radio_tune()`. Tuning takes 43 us at 160 MHz and the whole start 10 ms (measured), so a few ms at most. About 20 lines. Risk: the sensor changes three PHY
registers, which must not happen while a frame is on air. Values, power and limits stay as they are.

**Recommendation: now**, but after the experiment has shown an effect. Else only the counter for the temperature.

**Experiment.** One board next to the access point. Log temperature, damaged and repeated frames each 10 s for 10 minutes: cold start, then sending without pause. Then calibrate by
command and go on for 2 minutes. If the share of repeated frames does not change by the command, calibration is not the cause. A hair dryer makes the range
larger; that needs a person.

## 4. Acknowledgement in the PSM

**Stock.** The microcode follows each frame, compares the address, lets the MAC decrypt, and sends the answer 10 us after the end (code). The CPU gets one interrupt
after the DMA. Microcode can interrupt the CPU: it writes the bits of `MAC_INTSTATUS` at spr042 and spr043 (code; public names psm_macintstatus, 0x18001484 and
0x18001486). For example bit 0 at `L0CD7`, which is the known "suspended".

**We.** `look()` in `firmware/wifi/link.c` each 10 us, and `hear()` stays with a frame for us until its end.

**Cost.**

| share of the CPU | |
|---|---|
| little traffic | 13 to 16 % (measured) |
| receiving 1 MB | 27 to 34 % (measured), later up to 50 % at home |
| sending 1 MB | 23 to 28 % (measured) |

- The looks that find nothing take 0.5 us each (measured), 5 %; the way in and out of the interrupt is not in these numbers, about 4 % more (calculated).
- Most of the rest is waiting for the end of frames. A change for that is being tested on chip-sockets-bare: the interrupt leaves between two looks.
  In its first run a round of the main loop took 2 to 3 ms at most instead of 20 to 50. **That solves the worst part without the PSM.**
- After it, about half of the time in the interrupt are looks that find nothing to do yet (calculated from the same run). A bell saves those.
- Current: not known. The CPU of the chip is surely less than the receiver.

**Takes.** In steps, each useful alone:
1. *Bell.* The PSM waits until `MAC_RX_STATUS` shows a header, sets a bit in spr042, and waits for the end of the frame. The CPU unmasks it in the
   interrupt mask of the MAC (0x1800112C, public). `look()` runs from this interrupt, and from a timer only while something is to be sent. To find out: the number of the interrupt at the CPU.
2. *Only for us.* The PSM compares the address and rings only for our frames, and broadcasts.
3. *Answer.* The PSM writes answer and start. It has to know if there is a free block: one word in the shared memory, written by the CPU. It also has to
   know the result of checksum and decryption. The CPU computes the checksum of short frames itself today; the MAC knows it (the PSM has a condition for it,
   public), which one is to be measured.

The PSM program would be our own, from our notes on the hardware; no instruction of the vendor's is taken. Risks: no debugger; two processors use the same registers of the MAC, so
each register needs one owner; `MAC_MEM_ADDR` is one for all of the CPU.

**Recommendation.** The experiment for step 1 now, steps 1 and 2 after point 2, step 3 only if an access point or Block Ack needs it or the CPU gets too late.
Count the frames whose end was missed: in the run above 0 to 14 of some 800.

**Experiment**, without radio on air, one board for one minute: a PSM program that sets bit 7 in spr042 each ms and counts in a shared word (bit 7 is free for such use, public). The CPU unmasks it
and installs a handler with `cyw_irq()` on each number from 0 to 31, which notes its number and the time and clears the bit. Good: one number, as many calls as
the PSM counted, and a delay of a few us. If no handler is called, the line of the MAC is not connected to the CPU after a reset, and that has to be set up first.

### Channel access and retries in the PSM

**Stock** draws the random number and starts in the microcode, repeats there with a growing range, and reports once (code, `L01B1`, `L02FB`).

**We** use the same hardware: `MAC_BACKOFF` counts down by itself while the channel is free, and `MAC_TX_CONTROL.LISTEN` waits for it (measured). The CPU only draws
the number and starts (`mac_backoff()`, `go()`). So little is left to move. What would be gained is a CPU that is not needed between the
tries; with 16 to 30 % repeats that is a few hundred calls for 1 MB.

**Recommendation: never for itself.** With it the PSM would need the frame, the keys, the rates and the lifetime of a packet, and that is the control which should stay with us. If
several parts of an aggregate ever have to be handed over faster than the CPU can, then only that.
**Experiment**, if wanted: leave the start waiting instead of taking it back after 20 us in `go()`, and count how often a frame comes in between.

## 5. 802.11n with aggregation

On chip-sockets-11n; only the relation to the rest here.

- **Stock** sends and receives aggregates with Block Ack (code). **We** have single frames of 802.11g. In a test: single HT frames both ways, and the
  Block Ack in time, 6.4 us after the frame, where about 7 are allowed (measured).
- **64-QAM first.** 48 and 54 Mb/s and MCS 5 to 7 use it. Our receiver took 94 % of the vendor's short frames at 54 Mb/s, but 84 % of ours (both boards
  in both roles), and its gain is not the cause. So it is mostly our sender (measured). Long frames lose more, and board a more at 8 dBm than at 5. More
  in [80211n.md](80211n.md#who-loses-64-qam).
- **Cost** (calculated, without repeats; the quality of the rates is measured):

| | 1 MB on air | with pauses | rate usable today |
|---|---:|---:|---|
| 24 Mb/s, as now | 417 ms | 493 ms | yes |
| 36 Mb/s | 293 ms | 369 ms | yes |
| MCS 4 | 285 ms | 361 ms | yes |
| 36 Mb/s, A-MSDU of 2 | 269 ms | 307 ms | yes |
| MCS 4, A-MSDU of 2 (short guard interval) | 256 ms (233) | 294 ms (271) | yes |
| MCS 4, A-MPDU of 4 | 245 ms | 264 ms | yes |
| 48 Mb/s | 230 ms | 306 ms | at 5 dBm, about 1 of 10 is lost |
| 54 Mb/s | 210 ms | 286 ms | at 5 dBm, about 1 of 4 is lost |
| MCS 7, A-MSDU of 2 | 165 ms | 203 ms | no |
| MCS 7, A-MPDU of 4 | 153 ms | 172 ms | no |

- **Small packets gain most**: 360 TCP acknowledgements take 30 ms on air at 36 Mb/s, and 8 ms with 8 of them in one A-MSDU (calculated).
  Only if 8 wait at the same time.
- **Takes**: QoS headers, and with them another place for the packet number in AES, an agreement for Block Ack, memory in the transmitter.
- **Recommendation**: 1. Our sender at 64-QAM, first its missing correction of I and Q; until then 5 dBm or less. 2. A-MSDU of 2 for sending: the queue and the acknowledgement stay as they are. 3. A-MPDU: the CPU is
  in time for the Block Ack, so it does not have to wait for point 4. But of a received aggregate only the first part is right so far.
- **Experiment**: the ones in work there.

## 7. Security of joining

- **Stock** joins open networks, WPA2 and WPA3, with protected management frames (PMF). Read in its code.
- **We** join WPA2 and WPA3, the latter always with PMF: see [own-firmware.md](own-firmware.md#wpa3). With WPA2 there is no PMF: a network that insists on it
  there stays closed, and anybody near can throw us out of one with a forged goodbye.
- **Open networks** are missing. No keys, but frames without encryption must then be let in, and only there.
- **Recommendation**: open networks last or never: each exception from "never without encryption" is a risk.

## 8. Choice of the rate

- **Stock** chooses for each station from what was acknowledged (module `ratesel`, called for each frame: code; its rules were not read).
- **We**: 24 Mb/s for 4 tries, then 6, then 1 (`go()`).
- **Cost**: near the access point none that could be measured: a choice was built on chip-sockets-bare and did not get better than the fixed rate. 54 Mb/s could halve the time on air (calculated),
  but at 10 dBm no frame of 64 got through, at 8 dBm 51 of 66, and on the other board nearly none (measured). At the edge of the range each frame loses 4 tries.
- **Takes**: the code exists as a patch. What is missing is the reason for the losses above 24 Mb/s.
- **Recommendation**: later. First point 1, because collisions look like a bad rate to every such choice. Then again at the edge of the range. Then the smallest
  version: begin where the last frames got through.
- **Experiment**: one board where the access point is heard at -75 to -80 dBm, 1 MB each way, and count on which try each frame got through. If more than a third needs the 5th, it is worth it.

## 9. Roaming

- **Stock**: looks for a better access point when the signal is weak or frames get lost (names for the limits; the module for 802.11r is built in).
- **We**: **done** on the PC, not yet on a board: see "Another access point" in [own-firmware.md](own-firmware.md). 0.3 to 0.5 s without
  network when the access point vanishes, 6.8 s before, and 33 ms for a move to a better one.
- **Left, with what it costs**:
  - *The key of the network per access point (PMKSA caching)*: nothing to gain with WPA2 and a password, where the key is the same
    everywhere and the four messages are all there is. With WPA3 it saves the SAE exchange, about 0.2 s of CPU and 4 frames, when we
    come back to an access point. A table of 4 entries of 54 bytes inside `approach()`. Worth it once WPA3 is there.
  - *802.11r*: saves the four messages, 2 frames each way; how much of our 33 ms that is was not measured. It needs the key hierarchy of 802.11r
    (three more derivations), two more elements in four frames, and access points that are set up for it, which home networks
    rarely are. Not worth it for what we measured.
  - *802.11k and v*: the access point tells the channels of its neighbours, or asks us to move. We already know the channels of all
    that we ever heard, and a search of them is one question of 30 ms. A list from the access point would save the first wide
    search, 0.55 s of looking once. v needs an answer to a request that anybody can forge in WPA2. Not built.

## 10. Bluetooth next to Wi-Fi

- **Stock** shares the antenna, `btc_mode=1` in the board's table. The microcode takes part: it reads requests and switches `MAC_ANT_A` and `MAC_ANT_B` (code, `L145C` to
  `L14B8`). When which side wins was not read.
- **We**: the antenna follows the Wi-Fi receiver: Bluetooth has it while no network is wanted and between the beacons, Wi-Fi whenever it
  listens or sends. See [own-firmware.md](own-firmware.md#bluetooth-next-to-wi-fi) for the rule and the numbers.
- **Cost**: with Wi-Fi awake, so while it searches, joins and transfers, Bluetooth is 32 dB weaker (measured). Next to each other a
  connection lives through a transfer of 1 MB each way (5 of 5), across a room it would not (calculated).
- **Takes**, to give way to a Bluetooth connection during a transfer: to know when Bluetooth is on air. A proposal with its cost is in
  own-firmware.md; the vendor's way is in the microcode and was not read.
- **Recommendation**: leave it until somebody needs a connection across a room during long transfers.

## 11. Access point

- **Stock**: beacons from the microcode at their time, a key for each station, packets kept for those that sleep (code, partly names).
- **We**: there for 4 stations, see [own-firmware.md](own-firmware.md#access-point): beacons by the interrupt, a key for each station, frames for those that sleep in the memory of the transmitter. Left: WPA3, the board in a network at the same time, new keys while the network is open, 802.11n.
- **Takes**: beacons by a timer are possible on the CPU. But each of several stations may send at any time, so there is no sleep, and the steps of point 4 pay off.
- **Recommendation**: later, as wanted. Nothing above makes it harder.
- **Experiment**: a beacon each 102.4 ms from `mac_send()` for a minute, and a second board notes how late they are.

## Country limits and power

- **Stock** has a table of channels and highest power for each country, held by measuring its own power (role from strings and public driver, not followed).
- **We** send only on the channel where we heard the access point, with a fixed 10 dBm at most, and only listen while searching ([own-firmware.md](own-firmware.md#radio-limits)).
- **Recommendation**: change nothing. Never raise the power to win range without somebody who measures it. 12 and 13 stay allowed only because the access point is heard there.

## Counters

- **Stock** has some 60 counters in the shared memory of the MAC from word 0x70 on: frames sent, acknowledgements received, answers that did not come, bad checksums, frames without
  room. The order is public (brcmsmac, `macstat`); it was checked at two places in the microcode (frames without room, frames to groups).
- **We** have 7 in `wmac_count_t`. They cannot tell why a frame was sent again.
- **Cost**: each question needs a new build, and 16 to 30 % repeats have no known cause.
- **Recommendation: now**, few: successes by the number of the try (8 words), frames begun while others had the channel reserved, ends that were missed, the longest wait for the channel. They stay in
  the build, 50 bytes.
- **To compare with stock** do not read its counters while it runs: that needs `MAC_MEM_ADDR`, which the firmware uses at any time. Listen with a second board instead and count the bit "again" in
  the headers. It says the same for both, whatever the listener misses.

## Smaller things that stock has

| | | |
|---|---|---|
| less sensitive in strong interference | names (`interference`, `glitch_based_crsmin`) and a counter for false starts | later. First count how often a frame begins and nothing comes |
| CTS before fast frames if old devices are there | public | later. The beacon tells it. Only for networks with 802.11b |
| traffic classes (WMM) | code, several queues | with 802.11n, not before |
| empty frames so that the access point does not forget us | strings (`mkeep_alive`) | comes with point 2, as sleeping sends them |
| ARP answers and filters while the Pico sleeps | strings | not a gap: our chip has the whole TCP/IP |

## The first experiment

**Question:** do our frames get lost because we do not keep to the reservations of others? And what does stock do on the same channel?

**Part A, only counting.** One board, `-p custom`, home network, below 2 minutes. `hear()` notes until when the channel is reserved for each frame that is not for us: time of its end plus duration, bit 15
clear. For frames that are left early the end comes from the length in the PLCP header. `go()` counts, for each try, if that time is not over, and `turn()` if the try was acknowledged. Two by two numbers:

| | acknowledged | not |
|---|---|---|
| sent into a reservation | a | b |
| sent in free time | c | d |

4 times 1 MB from the board to the PC, about 3500 tries. Nothing changes on air.

- **NAV is worth it** if b is at least a fifth of b + d, and b / (a + b) clearly above d / (c + d).
- **It is not** if a + b is below 2 % of all tries. Then only the duration is set right, and the cause is looked for elsewhere: d by number of the try, strength and length of the frame.

**Part B, only if A says yes.** Two builds on the same board in turns, A B A B A B, 1 MB each way: as now, and with NAV, the right duration and the answer at the basic rate. Compare transmissions for 1 MB, frames that came twice,
KB/s and the longest pause. Good: fewer transmissions in each pair, and not slower.

**Part C, the comparison with stock**, two boards, 3 minutes: one listens with the program of Part A on the channel of the access point without joining, and counts frames from the other with and without the bit "again", and
writes down the duration in its data frames and the rate of its answers. The other sends 4 times 1 MB, in turns with the vendor firmware and ours. This gives the number that is missing in all
comparisons until now: how often stock repeats under the same conditions.

## Not found out

- Why 16 to 30 % of our frames are repeated, and how many stock repeats.
- The current of the chip alone: receiver, CPU, both asleep. The meter shows the whole board, see point 2.
- Which interrupt number the MAC has at the CPU, and what wakes a CPU whose clock is off.
- How long the receiver needs after `ROM_RX_OFF`, and if the zero stays right.
- Whether stock wakes 300 or 2400 us before a beacon on this chip.
- The rules behind rate, roaming and the antenna in stock.
