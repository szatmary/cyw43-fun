# The vendor Wi-Fi firmware

How the CYW43439 Wi-Fi firmware (version 7.95.49, image `w.raw`) uses the hardware. Read
[vendor-firmware.md](vendor-firmware.md) first for the memory map, the evidence markers (**measured**, **code**,
**earlier**, **guess**) and the rule that no vendor code or tables are reproduced. Addresses are ROM (0x8xxxxx) or
resident RAM (0x00xxxx) in `w.raw`. Function names are the vendor's own, recovered from its log strings; a name is what
the firmware calls the routine, checked against the call graph, but it is a label, not proof of behaviour, and the flow
below was confirmed by reading the code at the given addresses.

## The software shape: RTE, interrupt, DPC

The firmware runs on the HND "RTE" runtime on the single Wi-Fi CPU: one main context, a hardware interrupt that records
what happened, a deferred handler (DPC) that does the work, and software timers. There is no pre-emption; long jobs are
split across timer callbacks and the watchdog.

- **The DPC** is `wlc_dpc` at 0x85f710 (code, read at that address). It takes a snapshot of the MAC interrupt status
  (`ldr` from the hardware structure at offset 0x58), then tests the bits and calls a handler for each: transmit status
  (`wlc_bmac_txstatus` 0x84fb8c), a received frame (0x84f3f8 → `wlc_recv`), the power-management queue
  (`wlc_bmac_processpmq` 0x84f1b4), a noise-sample result, and several more. It returns whether more work is pending.
- **The scheduler** around it is 0x818c24 (code): it runs `wlc_dpc` and, while a "more pending" flag stays set (a byte at
  offset 0xac of the `wl` structure), schedules it again. So one interrupt can drain many frames, and the DPC yields
  between batches instead of holding the CPU.
- **Timers** drive everything that is not interrupt-work: the ~1 s `wlc_watchdog`, the PHY calibration watchdog, the
  roam timer, PS-Poll and APSD timers, the group-key (`gtk`) timer, association and retry timers (code, many `*_timer`
  strings). The MAC microcode has its own watchdog; the firmware logs "PSM microcode watchdog fired ... Resetting" if it
  stops (code).

The host never touches this loop directly. It exchanges frames and commands over the bus (see "The bus" below), which
raises the interrupt on the CPU; the CPU raises `SDIO_HOST_STATUS.NOTIFY` (measured, [registers.md](registers.md)) to wake
the host.

## Receiving a packet, step by step

The chain is (names from strings, order confirmed in the call graph and by reading `wlc_dpc` and `wlc_recv`):

```
air → PHY → MAC (d11) + microcode → RX DMA → pool buffer → wlc_recv
    → AMSDU de-agg (hw) → AMPDU reorder → wlc_recvdata_ordered
    → wsec decrypt check → dngl → SDPCM/BDC → bus → host
```

1. **On air and in the MAC.** The PHY and the MAC receive the frame. The microcode matches the address, and — this is the
   key point for our use — decrypts CCMP **inline** as the frame streams from the radio to the DMA: `MAC_CRYPTO`
   (0x180017c0) is set to "radio → DMA with AES" and the MIC-valid bit (`MAC_CRYPTO.WRONG`) is left for the CPU to read
   (measured, [registers.md](registers.md); this is the same path our `chip/cyw_rx.c` and `cyw_ccmp.c` drive). The CPU
   spends no time on AES for a normal data frame.

2. **RX DMA into a pool buffer.** The MAC's receive DMA (`MAC_RX_DMA` 0x18001220, the `dma64` engine; strings
   `dma64_*`, `rxfilltrig`) writes the frame into one buffer from the guaranteed pool (`g-pool`, 50 × 1920 B, earlier).
   A few status words are prepended (`MAC_RX_HEADER`), and `MAC_RX_DMA.OFFSET` leaves room at the front so the 802.11
   header lands aligned (measured). The descriptor ring has several entries, each with its own buffer, so the next frames
   land while the CPU works on this one. The pool **refills itself** (`rxfilltrig`): the CPU does not hand buffers back one
   by one during receive.

3. **`wlc_recv` (0x82ed70).** The DPC's receive handler (0x84f3f8) pulls the finished buffer off the ring and calls
   `wlc_recv`. It reads the signal strength (`MAC_RX_RSSI`, measured), classifies the frame, and splits management/control
   frames (`wlc_recv_mgmt_ctl` 0x8206e8) from data. Beacons can be parsed in pieces (`wlc_recv_process_partial_beacon`).

4. **Hardware A-MSDU de-aggregation.** For data, `wlc_recvamsdu` (0x83f870) and `wlc_amsdu_deagg_hw` (0x83f328) split an
   aggregated frame into its sub-frames. The "hw" in the name and the AMSDU ROM module (0x83ec00) say the MAC helps here;
   the CPU does not walk the sub-frames byte by byte. (Detail is 802.11n work; see `docs/80211n.md`.)

5. **A-MPDU reorder.** `wlc_ampdu_recvdata` (0x83d854) puts the frame into the per-TID reorder window and releases frames
   in order (`wlc_ampdu_release_ordered`, `..._release_n_ordered`). Out-of-order frames wait; a Block-Ack covers a whole
   burst. This is why the firmware answers a long download with far fewer acknowledgements than we do.

6. **`wlc_recvdata_ordered` (0x82f2c0).** The per-frame data path: it checks the encryption state and, at 0x8833c4
   ("unsupported unencrypted frame from %s"), refuses a frame that should have been encrypted but was not — the same
   safety our `ccmp.c` has. It then calls the supplicant/authenticator for EAPOL key frames (`wlc_sup_eapol`,
   `wlc_auth_eapol`), so the four-way handshake and group-key renewal happen **in the firmware** (`idsup`/`idauth`).

7. **Decrypt and integrity.** `wlc_wsec_recvdata_decrypt` (0x882690) handles what the hardware did not: it confirms the
   CCMP MIC result, checks the packet number against replay, and for TKIP/WEP runs Michael/RC4 in software; it can also
   run software AES through the ROM (it references `ROM_AES_KEY_ENCRYPT` 0x80d84c and the AES-decrypt ROM near 0x80cf98),
   which is how protected management frames and any non-inline case are handled (code). A bad frame is tossed
   (`wlc_wsec_recvdata_enc_toss`) and logged as a CCMP/TKIP MIC error (code).

8. **To the host.** The accepted Ethernet frame goes through the "dongle" routing layer (`dngl_sendpkt`, `dngl_finddev`
   — it picks the interface) and out over the bus as an SDPCM frame with a BDC data header (`sdpcmd_sendup` 0x80ebc4;
   strings `bdc`, `SDPCMD CDC driver`). The host's DMA reads it over gSPI.

**Who frees what (code + earlier).** The pool buffer is owned by the DMA until `wlc_recv` takes it; after the frame is
sent up the bus (or tossed) it returns to the pool, and `rxfilltrig` keeps the ring full. The CPU never copies the
payload between buffers on this path — the frame stays in the one pool buffer from the DMA until the bus reads it. That
is the property we want and do not have.

## Sending a packet, step by step

```
host → bus → SDPCM/BDC → dngl → wlc_sendpkt → rate/header → wlc_txfifo
    → dma64_txfast → TX FIFO in MAC → microcode + PHY → air
    → (Block-)Ack → wlc_bmac_txstatus → free
```

1. **From the host.** A data frame arrives over the bus as SDPCM+BDC and is taken by the SDIO/SDPCM handler
   (`sdpcmd_dpc` 0x80e00c, `sdpcmd_tx` 0x80ec7c, `sdpcmd_txsubmit` 0x80f24c). Several host frames can be "glommed" into one
   bus transfer (`txglom`, `maxtxpktglom`, `txglomalign`), so one bus wake-up carries many packets. Flow control uses WLFC
   credits (`proptx_credit_thresh`): the host is told how much room there is instead of being made to wait.

2. **`wlc_sendpkt` (0x83130c).** The core builds the 802.11 frame: it finds the station control block, picks the rate
   (the `ratesel` module, ROM 0x87ae00), builds the MAC header (`wlc_hdr_proc`), sets up the transmit descriptor with the
   key index and rate, and for TCP/UDP can offload the checksum (`tso`). QoS data goes to the matching FIFO.

3. **`wlc_txfifo` (0x834194) and the DMA.** The frame is queued to one of the MAC transmit FIFOs through the `dma64`
   engine (`dma64_txfast`; `MAC_DMA0` 0x18001200, measured). A-MPDU collects several frames into one aggregate through an
   aggregation FIFO (`aggfifo_enque`) before they go on air. The CPU's job ends when the frame is queued; it does **not**
   wait for the channel or the acknowledgement.

4. **On air.** The microcode and PHY do the radio part: wait for a free channel, run the random backoff, send the PLCP
   preamble and the frame, and — with no gap — receive the acknowledgement or Block-Ack. `MAC_TX_CONTROL.LISTEN` and the
   backoff/IFS registers are the same ones our own code drives (measured, [registers.md](registers.md)). The CPU is free
   the whole time.

5. **Completion.** When the MAC finishes, it raises the interrupt; the DPC calls `wlc_bmac_txstatus` (0x84fb8c), which
   reads how many tries it took and whether it succeeded, feeds that back to rate control, and for A-MPDU
   `wlc_ampdu_dotxstatus` reconciles which sub-frames the Block-Ack covered and re-queues the rest. The buffer is then
   freed. "Total attempts %d succ %d" is logged (code).

**The queue is the point.** The firmware always has the next frame ready in a FIFO while one is on air, and a retry is a
re-queue, not a re-copy from the host. Our stack copies lwIP's packet into the transmit memory for **each try** and the
main loop blocks until the acknowledgement (up to 91 ms seen, [net-without-firmware.md](net-without-firmware.md)). Copying
this model is item 2 on the take-over list.

## The split: CPU, microcode, hardware

| job | who | note |
|---|---|---|
| carrier sense, backoff, PLCP, send/receive timing, acknowledge within 10 µs | **microcode + MAC** | the deadline work; the CPU cannot meet 10 µs ([net-without-firmware.md](net-without-firmware.md)) |
| CCMP encrypt/decrypt of data frames, inline with the DMA | **MAC hardware** | `MAC_CRYPTO`; no CPU time |
| TCP/UDP/IP checksum on transmit | **MAC hardware** | `tso` |
| A-MSDU split, A-MPDU burst, Block-Ack bookkeeping | **MAC + CPU** | hardware does the heavy part, CPU keeps the window |
| replay check, MIC confirm, TKIP/WEP, management-frame crypto | **CPU (software, ROM AES)** | the cases the inline engine does not cover |
| rate selection, retries policy, aggregation decisions | **CPU** | from transmit status |
| join, keys, roaming, power-save policy, beacons | **CPU** | timers and the DPC |

The clean division is the lesson: the CPU is never in the path of a byte that the hardware can move or transform, and it
is never blocked waiting for the radio.

## Acknowledgements, retries, rate control

- **Acknowledge / Block-Ack (measured + code).** The microcode sends the acknowledgement; for an A-MPDU burst the other
  side answers with one Block-Ack for up to a window of frames, so a 1 MB download is covered by far fewer ACK frames than
  our one-ACK-per-two-segments. We answer in software from the interrupt and cannot aggregate.
- **Retries (code).** A failed frame is retried by the MAC from the transmit descriptor; `wlc_bmac_txstatus` reads the try
  count. The retry does not go back to the host.
- **Rate control (code).** The `ratesel` module adapts the rate per station from the success/failure feedback, across the
  802.11b/g/n rate set. Ours starts every frame at 24 Mb/s and steps to 6 then 1 after fixed try counts — it loses four
  tries on a weak link before stepping down. Matching the feedback loop is item 5.

## Keys and the crypto hardware

- **Inline engine.** `MAC_CRYPTO` / `MAC_KEY` / `MAC_AES_MODE` (measured) do WEP, TKIP and CCMP on frames going to or from
  the radio, not memory to memory. For CCMP the mode word is 0x110 and the key is eight 16-bit words (measured).
- **Key management (code).** `wlc_key_allocate` (0x85fd70) and `wlc_key_insert` (0x8606e4) place a key into a hardware key
  table in MAC shared memory and hand the slot index to the transmit and receive paths; `wlc_key_iv_init` / `..._iv_update`
  (0x860c9c / 0x860db0) run the packet-number counters. The table holds several keys (per-station pairwise keys plus the
  group keys), unlike our single-slot fast path that writes `MAC_KEY` for one key at a time. The exact slot count is not
  confirmed here (unknown).
- **In-firmware supplicant.** Because `idsup`/`idauth` are present, the four-way handshake, the PTK/GTK derivation and the
  group-key renewal run on the chip; the host only sees link events. In our stack this is `wpa.c` on the Pico today, to be
  moved into the chip (step 4 of [net-without-firmware.md](net-without-firmware.md)).

## Power saving and sleep

The firmware implements **PM2** fast power save (strings `pm2_*`, `pm_dur`, code):

- It tells the AP it is asleep, then wakes for each beacon, reads the TIM to see whether anything is buffered for it, and
  sends a PS-Poll (`_wlc_pspoll_timer`, "no ACK from %s for PS-Poll") or stays awake for APSD traffic.
- Between beacons it shuts the receiver and radio off after an idle delay (`pm2_radio_shutoff_dly`, `pm2_sleep_ret`) and
  sleeps the CPU; it tracks how long it was awake (`pm_dur`).
- There is Wake-on-WLAN (`wowl`, `wowl_pkt`, TCP keepalive offload `tko`) and a `deepsleep` path for longer idle.

pico-sdk leaves PM2 on by default, which is why a board in the default mode misses about 1 in 10 broadcasts
([modules/net/README.md](../modules/net/README.md), measured). Our own stack has **no** sleep — the receiver is always on.
This is the only route to battery operation and is item 4.

## Joining and roaming

- **Joining (code).** Scan (`scan` module, PFN preferred-network offload `pfn_*`), authenticate and associate
  (`assoc`/`auth` modules at 0x844000), then the in-firmware handshake. Open, WPA2, WPA3 (`sae`) and mixed networks are all
  handled, and protected management frames (`mfp`) — the things our bare client refuses.
- **Roaming (code).** A full engine: `roam_off` to disable it, triggers on RSSI and on transmit failures
  (`txfail_roamthresh`, `txmin_roamthresh`), a background scan cadence (`roam_nfscan`, `fullroamperiod`,
  `roam_scan_piggyback`), and environment/motion heuristics (`roam_env_detection`, `roam_motion_detection`). Fast BSS
  transition (`fbt`, 802.11r) lets it re-key quickly on roam. Ours does not roam at all; it stays until the signal is lost.

## Access point

The firmware can be an AP (AP module 0x83fa00, `bsscfg`, MBSS strings): it builds and updates beacon templates
(`_wlc_bss_update_beacon`), keeps a per-station key, buffers frames for sleeping stations and sets the TIM, and has its
own authenticator. Our `modules/net/ap` drives this through ioctls. A from-scratch AP of our own would need beacons on
time, a key per station, and buffering for sleepers — 10 days of work (estimate, [net-without-firmware.md](net-without-firmware.md)).

## 802.11n aggregation (overview)

The firmware does A-MSDU (several Ethernet frames in one 802.11 frame) and A-MPDU (several 802.11 frames in one burst
under one Block-Ack), with a per-TID reorder window on receive and an aggregation FIFO on transmit (`aggfifo_enque`,
`addba`/`delba`, `ampdu_tx_density`). This is the largest single efficiency gap for air time: a 1 MB send at 65 Mb/s with
ten frames per burst is about 145 ms on air, calculated, against ~450 ms for our single frames
([net-without-firmware.md](net-without-firmware.md)). The depth — how the PHY sends HT frames, the exact window and
density handling — is studied on branch `chip-sockets-11n` and will be written up in `docs/80211n.md`.

## Calibration and temperature

The LCN20 PHY is re-calibrated over the life of the connection (strings, code):

- **Periodic calibration.** `wlc_phy_watchdog` runs calibration on a cadence (`cal_period`, `phy_percal_delay`), triggered
  also by RSSI change (`rssi_activate_perical_watchdog`).
- **Temperature.** `phy_tempsense` / `phy_sromtempsense` read the on-die sensor (via `ROM_SENSE` 0x8738ac, measured), and
  the TX gain is compensated for temperature (`gain_cal_temp`, `temp_comp_trloss`). So output power and the IQ/DC
  corrections track the chip warming up.
- **TX power (TSSI).** Closed-loop power control from the TSSI detector: `wlc_lcn20phy_tssi_setup`,
  `wlc_lcn20phy_idle_tssi_est`, `wlc_lcn20phy_save_idletssi` (code). The firmware measures its own output and holds the
  target; the allowed targets come from the CLM table (below).

Our radio code calibrates the oscillator when it tunes and the DC offset once at the start; it does not repeat with
temperature ([net-without-firmware.md](net-without-firmware.md)). Over hours and across temperature this matters, which is
why that document marks temperature as "forbids" for products without it.

## Country limits and transmit power

The firmware carries a CLM (Country Locale Matrix) blob — a table of allowed channels and the highest transmit power per
rate for each country and regulatory revision (strings `clmload`, `wlc_handle_clm_dload`, `ccode`, `country_rev`,
`autocountry`, `wlc_write_country_ie`; code). The blob is appended after the firmware in the file (the pack tool keeps it
separate, see `tools/wifi_firmware.py`). Its role is to keep the radio within the law: the TSSI loop above holds the power
at or below the CLM target for the chosen channel and rate. This document describes only the role of these tables; their
contents and format, and how the limits are enforced, are out of scope (and our own stack has nothing equivalent — nobody
keeps the limits without the firmware).

## Coexistence with Bluetooth

Both CPUs share one antenna. The firmware arbitrates it (strings `btc_*`, code):

- **Parameters** `btc_params`, `btc_mode`, `btc_flags` tune the policy; `btc_siso_ack` and `btc_rxgain_thresh` adjust how
  Wi-Fi behaves while Bluetooth has the antenna.
- `phy_btc_restage_rxgain` (0x853a18, read there) changes the Wi-Fi receive gain when Bluetooth is active so a strong
  nearby Bluetooth transmit does not desensitise the Wi-Fi receiver.
- The firmware reads the Bluetooth core's state (`bt_regs_read`) and there is an MWS/LTE-coex bitmap (`mws_coex_bitmap`).
- The antenna switch itself is `MAC_ANT_A` / `MAC_ANT_B` (measured, [registers.md](registers.md)).

The Bluetooth side of coexistence is in [vendor-firmware-bluetooth.md](vendor-firmware-bluetooth.md).

## The bus to the host

The host↔chip protocol is Broadcom's SDPCM over gSPI (strings, measured for the registers):

- **SDPCM** frames carry a sequence number and a channel (control, event, data); glomming packs several into one transfer
  (`rxglom`/`txglom`).
- **CDC** carries ioctls and iovars — named commands and variables. The firmware exposes about **120** distinct iovar
  names across 19 tables (from `iov.py`, code): the whole control surface (`wsec`, `bsscfg`, `ampdu_*`, `roam_*`, `btc_*`,
  `pm2_*`, `ccode`, and so on).
- **BDC** is the small header in front of each data frame (priority, interface). "unsupported bdc protocol version" is
  logged on a mismatch (code).
- **Events** are asynchronous messages (`bcmevent`, the `event` module 0x85b000): link up/down, the handshake result, scan
  results, and so on. Our `wifi.c` reacts to `CYW43_EV_LINK` and `CYW43_EV_PSK_SUP`.
- The chip raises `SDIO_HOST_STATUS.NOTIFY` to interrupt the host; the host writes `SDIO_HOST_MAILBOX` to wake the chip
  (measured, [registers.md](registers.md)).

## The radio: start and channel change

The radio is an LCN20 PHY with a 20692 radio. The start and channel-change order is already reverse-engineered and driven
by our own `cyw_radio_start()` / `cyw_radio_tune()`; the firmware uses the same ROM routines (measured, and the ROM
function table in [registers.md](registers.md)). The order is:

1. **Bring-up:** clocks and PMU resources (`PMU_MAX_RES` bits for the PHY and fast clock), the MAC out of reset, the PHY
   clock and PLL (`MAC_PHY_PLL`).
2. **PHY setup:** `ROM_PHY_PULSE` (0x8712ec), `ROM_PHY_PRE` (0x86f8d8), `ROM_AGC_INIT` (0x86f2e8, ~90 registers),
   `ROM_RADIO_INIT` (0x871668: radio on, RC calibration, ADC).
3. **Tune to a channel:** `ROM_RADIO_TUNE` (0x8714e4) including the VCO (oscillator) calibration,
   `ROM_CHANNEL_PHY` (0x873d6c) and `ROM_CHANNEL_MORE` (0x8725a8) for the channel-dependent PHY registers, the resampler
   and SFO (`ROM_RESAMPLER`, `ROM_SFO`), and the analog TX low-pass (`ROM_LOWPASS`).
4. **Calibrations:** DC offset (`ROM_DC_CAL` 0x86fdd4), then the periodic/temperature loop above.
5. **Receive/transmit chains:** gain stages (`ROM_GAIN_SET`, `ROM_GAIN_MANUAL`), TX gain (`ROM_TX_GAIN`),
   `ROM_RX_OFF`/`ROM_TX_ON` to switch the chains.

**What we use already:** all of the above, through the ROM functions — our radio code calls the same ROM entries and
reaches `cyw_radio_start()` parity (measured; the PHY and radio sections of [registers.md](registers.md) are this work).
**What is missing in ours:** the periodic temperature-tracking calibration, TSSI closed-loop power, the CLM power limits,
rate-dependent power, and the HT (802.11n) PHY settings.

## What the vendor does better, and worse, for our use

**Better (for efficiency):**

| | vendor | ours today |
|---|---|---|
| copies on receive | zero (DMA → pool buffer → bus) | three (DMA buffer → queue → lwIP → ring) |
| send path | queue, non-blocking, MAC retries | copy per try, main loop blocks for the ACK |
| acknowledgements on air | Block-Ack over a burst | one per (few) frames |
| rate on a weak link | adapts from feedback | fixed 24→6→1 after fixed tries |
| sleep | PM2 between beacons, radio off | never sleeps |
| air time for bulk | A-MPDU at HT rates (~145 ms/MB calc) | single frames (~450 ms/MB calc) |
| calibration over time | periodic, temperature-tracked, TSSI power | oscillator + DC once at start |
| legality | CLM country/power limits | none |

**Worse (for our use):** it keeps ~130 KB of the chip's RAM that we could use for sockets and buffers; it carries a large
feature set we do not need (p2p, fbt, wowl, aoe, the whole supplicant) that we cannot strip; the host cannot see or change
when a frame is sent or where a received one lands; and it is a black box for debugging. Our bare stack joins a mixed
WPA/WPA2 network the same way (via TKIP broadcast) only once step 2 of [net-without-firmware.md](net-without-firmware.md)
is done — the firmware already does.

### Take over, ordered by use for efficiency

| # | idea | why | needs vendor code? |
|---|---|---|---|
| 1 | one pool buffer from the DMA to the host, a buffer per descriptor | removes 2–3 CPU copies per frame; biggest win | no |
| 2 | non-blocking send queue, MAC does the retries, completion frees the buffer | main loop stops waiting for the air | no |
| 3 | let the MAC/microcode acknowledge and back off; wake the CPU once per frame | frees the 10 µs-deadline work from the CPU | a PSM program (ours) |
| 4 | PM2-style sleep between beacons | only path to battery use | no, but needs a clock that runs while asleep |
| 5 | rate control from transmit status; periodic temperature calibration | fewer retransmissions; stable over hours | no |
| 6 | A-MPDU / Block-Ack (802.11n) | least air time for bulk | no; see `docs/80211n.md` |

None of these require running vendor code; they are patterns to copy. Items 1–3 are the first for speed and power and do
not touch the radio.

## What is unknown (Wi-Fi)

- The number of hardware key slots and the MAC shared-memory key-table layout (described qualitatively above).
- How the microcode signals the CPU for each received and sent frame, and its internal state machine — the 44 KB of
  microcode was not disassembled here; only the CPU side is read.
- The CLM blob's contents and format, and exactly how the power limit is applied per rate (role only, by rule).
- The firmware's counters for retransmissions and Block-Ack success are not read out here, so the vendor's own
  retransmission rate in our test conditions is not compared against our measured 834–935 transmissions per MB
  ([net-without-firmware.md](net-without-firmware.md)); doing so would need a board run reading the relevant iovar
  counters after a 1 MB transfer.
- Whether the inline crypto engine can decrypt short frames that never reach RAM by DMA (open in our own work too).
