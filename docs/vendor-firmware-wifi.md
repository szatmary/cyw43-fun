# The vendor Wi-Fi firmware

How the CYW43439 Wi-Fi firmware (version 7.95.49, image `w.raw`) uses the hardware. Read
[vendor-firmware.md](vendor-firmware.md) first for the memory map, the evidence markers (**measured**, **code**,
**earlier**, **guess**) and the rule that no vendor code or tables are reproduced. Addresses are ROM (0x8xxxxx) or
resident RAM (0x00xxxx) in `w.raw`. Function names are the vendor's own, recovered from its log strings; a name is what
the firmware calls the routine, checked against the call graph, but it is a label, not proof of behaviour.

**Evidence basis (read this for the "(code)" vs name distinction).** The packet-flow steps (receive, transmit,
microcode, keys, the split table) were confirmed by reading the code at the given addresses and are marked **code** or
**measured**. The *feature* sections further down (power save, roaming, calibration/temperature, TSO) rest largely on the
firmware's own **names** — iovar/tunable and function-name strings, and the build banner's module list — which prove a
feature is compiled in and configurable but do not by themselves trace what it does; those are now marked **name-derived**
where that is the case. All of this is the **shared ROM plus the `w.raw` RAM image, version 7.95.49**. The combined
Wi-Fi+Bluetooth image `wb.raw` (7.95.61) has the **same feature-module banner** (`…-idsup-idauth-…-btcx-…-fbt-mfp-sae-…`)
plus `nvd`/`btsdio`, so these feature claims hold for both versions; `btcx` (coexistence) is in **both**, not only the
combined image.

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

### Start, interrupts and the idle loop (CPU level)

The Wi-Fi CPU is a standard **ARM Cortex-M3** (CPUID 0x412fc230, r2p0, from the ROM analysis). This is the machinery under the
RTE model above; all addresses here are in the resident RAM image `w.raw` (0x00xxxx) unless marked ROM, read with
`arm-none-eabi-objdump`.

- **Vector table and reset.** The vector table is at RAM **0x0**: the reset handler is at **0x1464**, and a single shared
  default handler at **0x1390** backs NMI, HardFault and every IRQ without its own handler. The initial-SP slot (0x0) is
  **0**, so the reset path loads the main stack pointer itself rather than from the table. The reset handler reads the
  reset cause and walks the backplane core list before entering the C runtime (code).
- **System init (0x17404, code).** Sets the Cortex-M3 control registers directly: **CCR** (`0xe000ed14`) turns on the
  divide-by-zero trap and selects 4-byte stack alignment; **DEMCR** (`0xe000edfc`) turns on trace/DWT and the debug
  monitor, and a **DWT** watchpoint-function register (`0xe0001024`) is programmed; a baseline NVIC priority is written
  through **IPR** (`0xe000e400`, value 0x20).
- **Interrupt lines.** The **NVIC** drives the low **16** lines only (every enable/disable is masked with `0x0000ffff`).
  Per-line enable is a write to **ISER0** (`0xe000e100`), disable to **ICER0** (`0xe000e180`); a critical section masks
  everything through **PRIMASK** (`cpsie i` / `cpsid i`, the one-instruction helpers at RAM 0x13d4 / 0x13d8). The line
  numbers are **not fixed**: each backplane core (the d11 MAC, the SDIO/gSPI bus, the timers) is mapped to an NVIC line at
  run time by the SI out-of-band routing (`1 << line`, the loop at 0x174d0), and its priority is programmed through IPR.
  So "which line is the MAC" is assigned during bring-up, not a constant in the image.
- **The idle loop sleeps.** The idle path ends in a **`wfi`** primitive (ROM **0x809e40**: `wfi; bx lr`): the single main
  context puts the CPU to sleep until the next interrupt instead of busy-spinning. (`wfe` appears separately, for
  bus/spin-wait loops, ROM 0x81578c and others.) This is why the CPU draws little between events even though the RTE is
  not a tickless RTOS.
- **The tick is hardware, not SysTick.** The Cortex-M3 **SysTick** (`0xe000e010`) is never referenced in either image; the
  RTE's time base is a **backplane hardware timer** (the PMU/ChipCommon timer) plus the d11 **TSF**, which is why the MAC
  keeps the TSF running while the CPU naps (see *The MAC microcode*). The ~1 s software watchdog above is a timer callback
  on top of that, not a CPU tick.
- **Stacks.** The RTE runs one main context (no pre-emptive threads). The concrete stack sizes are set by the HND boot
  code — the vector table carries no usable initial-SP value — and are **not recoverable as constants** from the shipped
  image here, so they are left unknown.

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
   land while the CPU works on this one. The ring is **re-posted in batches** from the pool when it falls below a fill
   threshold — `rxfilltrig` is that threshold (a firmware string/tunable, name-derived; the refill itself is `dma64`'s
   `dma_rxfill`, not a hardware self-refill) — so the CPU does not hand buffers back one by one during receive.

3. **`wlc_recv` (0x82ed70).** The DPC's receive handler (0x84f3f8) pulls the finished buffer off the ring and calls
   `wlc_recv`. It reads the signal strength (`MAC_RX_RSSI`, measured), classifies the frame, and splits management/control
   frames (`wlc_recv_mgmt_ctl` 0x8206e8) from data. Beacons can be parsed in pieces (`wlc_recv_process_partial_beacon`).

4. **A-MSDU de-aggregation.** For data, `wlc_recvamsdu` (0x83f870) and `wlc_amsdu_deagg_hw` (0x83f328) split an aggregated
   frame into its sub-frames. The first round read the `_hw` suffix as "the MAC splits it"; reading the body of 0x83f328
   (code) corrects that — it is a **CPU software loop**: it reads each sub-frame's 16-bit length, adds the 14-byte
   sub-header, rounds up to the 4-byte pad, checks the running total against the frame length, and stops at 100 sub-frames,
   logging on a mismatch. So the CPU *does* walk the sub-frames; the "hw" names the path where the hardware delivered the
   whole aggregate in one buffer (as opposed to a scattered path), not a hardware splitter. (Detail is 802.11n work; see
   `docs/80211n.md`.)

5. **A-MPDU reorder.** `wlc_ampdu_recvdata` (0x83d854) puts the frame into the per-TID reorder window and releases frames
   in order (`wlc_ampdu_release_ordered`, `..._release_n_ordered`). Out-of-order frames wait; a Block-Ack covers a whole
   burst. This is why the firmware answers a long download with far fewer acknowledgements than we do.

6. **`wlc_recvdata_ordered` (0x82f2c0).** The per-frame data path: it checks the encryption state and, at 0x8833c4
   ("unsupported unencrypted frame from %s"), refuses a frame that should have been encrypted but was not — the same
   safety our `ccmp.c` has. It then routes EAPOL key frames to the supplicant/authenticator (the firmware's own names
   `wlc_sup_eapol` / `wlc_auth_eapol`, strings), so the four-way handshake and group-key renewal happen **in the firmware**.
   This one is not just a name: `idsup` and `idauth` are **compiled-in modules**, listed in the firmware's build banner
   (`…-idsup-idauth-…`, code) of both images (7.95.49 and 7.95.61), so the supplicant and authenticator are really linked
   in, not merely referenced.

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
   key index and rate. QoS data goes to the matching FIFO. The firmware also has a TCP-offload module (the analysis labels
   it `tso`, at ROM 0x887000; its functions are called from the transmit paths, code) — but `tso` is *segmentation*
   offload, and nothing read here shows the **MAC hardware** computing the TCP/UDP checksum for our traffic, so that
   specific claim is name-derived (see the split table).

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
| TCP segmentation/offload on transmit | **firmware module** (`tso`) | module present and called; *not* shown to be a MAC-hardware checksum — name-derived |
| A-MSDU split, A-MPDU burst, Block-Ack bookkeeping | **CPU + MAC** | the CPU walks A-MSDU sub-frames in software (0x83f328, code); the MAC does the on-air burst/Block-Ack timing, CPU keeps the window |
| replay check, MIC confirm, TKIP/WEP, management-frame crypto | **CPU (software, ROM AES)** | the cases the inline engine does not cover |
| rate selection, retries policy, aggregation decisions | **CPU** | from transmit status |
| join, keys, roaming, power-save policy, beacons | **CPU** | timers and the DPC |

The clean division is the lesson: the CPU is never in the path of a byte that the hardware can move or transform, and it
is never blocked waiting for the radio.

## The MAC microcode (PSM)

The 44 KB block at offset 0x2b87c of `w.raw` is the program for the MAC's PSM, the small 16-bit processor described in
[psm.md](psm.md). It was disassembled for this study with `tools/psm.py`'s `disassemble()`: each hardware instruction is
**7 bytes, big-endian**, and maps one-to-one onto the fields that function reads (`c = w>>39`, then three 13-bit
operands). The check that this unpacking is right: read big-endian, **6 297 of 6 512** words decode to a known opcode and
**every** one of 4 595 jumps lands inside the program; read the other way only 3 % decode. The program is **6 272
instructions** (to offset 0x363fc); the rest of `init2` is data. The listing is kept in `$B/vendorwork/uc.lst`, never in
the repository. Below, `L0123` is an instruction index, `sprNNN` a MAC register (the PSM sees the d11 registers at
`0x400 + 2·NNN`, so e.g. `spr004` is `MAC_RX_QUEUE`), and `[n]` a word of the shared memory it shares with the CPU. All of
this is **code** (read at the given indices) unless marked otherwise, for version 7.95.49.

### Main loop and idle

The loop top is `L0002` (the most-jumped-to point, 64 times). It first checks whether a capture is running (`CAPTURE`),
then a short list of hardware conditions and flags (`L0004`–`L000F`: carrier/energy, a copy in progress, transmit flags).
If nothing is pending it runs `nap` at `L0011` — the instruction that lets the clock stop — and wakes on the next event.
If anything is pending it falls into the dispatcher at `L0012`, which walks a set of shared-memory **deadline words**
(`[0xaXX]`, `[0xbXX]`) and compares each to the MAC microsecond clock (`spr119`/`spr11A`, the running TSF): that is how a
**timer or a beacon time (TBTT)** starts its handler. A **frame to send** starts when the transmit-request flag is set and
`MAC_TX_CONTROL` bit 0 is clear (`L0051`→ the transmit routine `L0D2F`); a **received frame** starts from the receive
condition tests (`MAC_RX_STATUS`, `L082D` onward). Two heavily-used helpers, `L0127` and `L012B`, read and write a PHY
register, spinning on the PHY busy bit (`spr018` bit 14) — the microcode touches the PHY (gain, antenna) often during
send and receive.

### Receiving

1. When a frame begins, the microcode programs the MAC to store it: it sets `RX_LONG` (`spr024`), `RX_EXPECT` and writes
   `MAC_RX_QUEUE` with the "store" command, and arms a **250 µs timeout** (`[0xc1f] = TSF + 0xfa`, `L0861`).
2. It waits for the 6-byte PLCP header (`jl RX_BYTES, 6`, `L0885`) and from it judges the **modulation** (OFDM/CCK/DSSS,
   `r23`) and computes the **length**; a length over the shared-memory limit `[0x5d]`, or a bad type, drops the frame
   (`L0886`–`L089B`). The computed length is written to `RX_EXPECT` so the MAC knows where the frame ends (`L08B5`).
3. It matches the transmitter/receiver **address** against a table in shared memory (hardware condition checks `0x47`/
   `0x56`, address words read through base `off4`, `L0968`–`L0989`) and turns the match into a **key-slot index** `r25`;
   `r25·8` plus the table base gives the key location (`L0989`–`L098A`).
4. For an encrypted frame it turns on **inline decryption**: it computes the packet-number offset into `MAC_AES_NUMBER_AT`
   (30 bytes, +QoS/+4-addr adjustments, `L094C`–`L0952`), loads the matched key — eight 16-bit words into `MAC_KEY` — and
   sets `MAC_AES_MODE` (0x110 for CCMP) and `MAC_CRYPTO`/`MAC_AES_CONTROL` with the cipher type (`L08B8`–`L08C0`,
   `L10FE`–`L112C`). The AES runs as the frame streams in; the microcode waits until enough bytes are present
   (`jext 0x6`, `L08C1`). If **no key matches**, it sets `MAC_CRYPTO` to pass the frame through undecrypted (`L09C2`) and
   lets the CPU's `wlc_wsec_recvdata_decrypt` deal with it.
5. It hands the frame to the **DMA** by writing `MAC_RX_QUEUE = 2` (`L09CE`); a frame that fails a check is **dropped**
   with `MAC_RX_QUEUE = 0x14` (`L0D16`). The CPU hears of a good frame through the **RX DMA completion interrupt** (the
   microcode does not copy it or poke the CPU itself); the PN/replay decision and the MIC-OK confirmation are left to the
   CPU. It then **acknowledges**: it loads the response rate from shared word `[0x11]` into `MAC_TX_RATE`/`MAC_TX_OFDM`,
   builds the response template, and writes `MAC_TX_CONTROL` with START (`L0CC7`–`L0CD5`), which the MAC sends one SIFS
   (10 µs) after the frame ends — exactly the deadline our own stack cannot meet on the CPU.

### Sending

The transmit routine reads a **descriptor** (the d11 "txhdr") that the CPU placed in front of the frame, through a
shared-memory base register (`off0`). The fields it reads (by offset within the descriptor):

| offset | meaning |
|---|---|
| `[0x2,off0]` | flags: whether an ACK is required, QoS, HT, and whether to send RTS/CTS (`L01F3`, `L0202`) |
| `[0x4,off0]`, `[0x5,off0]` | the transmit rate and OFDM settings → `MAC_TX_RATE`, `MAC_TX_OFDM` (`L0295`, `L02C0`) |
| `[0x18]`, `[0x30,off0]` | the frame's FIFO index and an "in transit" flag |
| `[0x21,off0]`, `[0x22,off0]` | a **lifetime deadline**; a frame past it is aborted (`L01C6`–`L01CD`) |
| `[0x1b..0x1e,off0]`, `[0x27,off0]`, `[0x3,off0]` | where the microcode writes the **status back** for the CPU |

- **Backoff and the contention window.** Before a transmission the microcode loads `MAC_BACKOFF` from a random value
  masked by the current contention-window word (`spr12D & [0x151]`, `L01B1`), then writes `MAC_TX_CONTROL` with
  START+LISTEN (`L01B2`). On a **retry** it recomputes the backoff, clamps it to at least 2 slots, and re-starts
  (`L02FB`–`L0302`); the contention window grows across retries.
- **Rate fallback.** The rate for each try comes from the descriptor's rate field; the microcode steps through the rate
  series the CPU put there as tries fail, and reports the rate actually used in the status it writes back.
- **RTS/CTS.** When the descriptor flag asks for it, the microcode sends an RTS (or CTS-to-self) frame first, built from a
  small template (`L01F3`–`L020C`), and only transmits the data after the CTS.
- **Status for the CPU.** When the frame finishes, the microcode writes the number of tries, the result, and the ACK
  information into the descriptor's status fields (`L0280`–`L0294`) and the MAC raises the transmit-status interrupt; the
  CPU's `wlc_bmac_txstatus` reads it. No frame data is copied back.

### Key slots

Keys live in a table in the PSM's shared memory, each **eight 16-bit words** (a 128-bit key). A frame's key is found by
**address match** (step 3 above), not by a key index from the host on the fast path; the slot index times eight, plus the
table base, is the key location. `MAC_AES_NUMBER_AT` is set per frame to the byte offset of the packet number, adjusted
for the QoS and fourth-address header fields. The **number of slots** is bounded by the address-match table; the exact
count is read from the CPU side in the next section (`wlc_key_insert`), not guessable from the microcode alone.

### Sleep

The microcode's whole contribution to power saving is the `nap` in the idle loop: when no frame, timer or transmit is
pending it naps and the MAC clock can stop until the next hardware event or TSF deadline. It keeps the TSF
(`spr119`/`spr11A`) running so it can wake for the next beacon. Turning the **radio and PHY** off, and the deeper PM2
sleep, are driven by the CPU (the power-management module and the PHY registers); the microcode only stops its own clock
between events. So "the receiver off between beacons" (in "Power saving" below) is a CPU action, not a microcode one.

### Block-Ack and A-MPDU (overview)

The receive path sets up the hardware to receive aggregated frames and the transmit path builds bursts, but the window
and Block-Ack bookkeeping are shared with the CPU (`wlc_ampdu_*`). The depth, and the calculated pay-off (54 Mb/s rate
selection first, then A-MSDU of two, then small A-MPDUs), is in `docs/80211n.md` on branch `chip-sockets-11n`: aggregates
of four already capture nearly all the air-time gain, and for our traffic fewer TCP acknowledgements save more than large
aggregates.

## The CPU side of the same interface

The CPU and the microcode meet at three shared structures: the transmit descriptor the CPU puts in front of each frame,
the status the microcode prepends to each received frame, and the key table. All offsets below are **code** (read at the
given ROM addresses) for version 7.95.49.

### The transmit descriptor (d11 TX header)

The CPU builds a fixed header in front of every outgoing frame; `wlc_get_txh_info` (0x82b8fc) reads it back field by
field, and the constant at 0x82b94e gives its length: **112 bytes (0x70)**; the 802.11 frame begins right after it. The
fields the code touches (byte offset within the header):

| byte | size | meaning | evidence |
|---|---|---|---|
| 0x00 | 2 | MAC transmit control, low | code 0x82b938 |
| 0x02 | 2 | MAC transmit control, high | code 0x82b942 |
| 0x08 | 2 | PHY transmit control — the **rate/OFDM** the microcode loads into `MAC_TX_RATE`/`MAC_TX_OFDM` | code 0x82b964; microcode word 0x4 (= byte 8) |
| 0x0a | 2 | PHY transmit control, second word | code 0x82b96e |
| 0x42 | 4 | transmit time / **lifetime deadline** (compared to the TSF) | code 0x82b92a; microcode word 0x21 (= byte 0x42) |
| 0x4c | 2 | **frame id** — echoed in the completion so the CPU matches the frame | code 0x82b91a |
| 0x76 | — | start of the PLCP/body region the microcode copies | code 0x82b952 |
| 0x8c | 2 | rate / PLCP length helper | code 0x82b978 |

The microcode's view of the same header (16-bit word offsets, previous section) lines up: its rate at word 0x4 is byte
0x8, its lifetime at word 0x21 is byte 0x42. The microcode also reads a **flags** word (RTS/CTS / ACK-required / QoS) and,
on completion, writes the **tries, result and ACK RSSI** back into the header's status words, which `wlc_bmac_txstatus`
reads. The remaining fields follow the public `d11txh` layout (brcmsmac `d11.h`); they were not all re-derived here.

### The received-frame status (d11 RX header)

The microcode prepends a status block to each frame before the DMA (`MAC_RX_HEADER` / `MAC_RX_HEADER_WORDS`, about
**12 words = 24 bytes**, measured, [registers.md](registers.md)); the CPU reads it from the start of the DMA'd buffer in
the bmac receive handler (0x84f3f8, which takes the buffer off the RX DMA object at `wlc_hw+0x140` and passes it up). The
fields we have confirmed it carries: the **signal strength** (`MAC_RX_RSSI`, measured), the **decrypt result** (the MIC-OK
bit of `MAC_CRYPTO`, measured), the frame length, and the 6-byte **PLCP** header, followed by the 802.11 frame. The full
byte layout matches the public `d11rxhdr`; only these fields were re-derived here. Our own `chip/cyw_rx.c` uses the same
prepend mechanism with 12 header words.

### The DMA rings

The d11 uses the `dma64` engine (strings `dma64_*`). Each descriptor is **4 words**: control flags (with a last/wrap
bit), byte count, buffer address low, address high (0) — measured in [registers.md](registers.md) (`MAC_RX_DMA_RING`).

- **Receive:** one ring (`MAC_RX_DMA`, 0x18001220). `OFFSET` leaves headroom so the 802.11 header lands aligned; the ring
  is fed from the guaranteed pool and auto-refilled (`rxfilltrig`). The CPU takes each finished buffer in the DPC and the
  pool hands it back after it goes up the bus.
- **Transmit:** several rings, one per traffic class / FIFO (the QoS categories plus broadcast); `MAC_DMA0` (0x18001200)
  is queue 0, the only one our own code drives. The CPU queues a frame to the matching ring; the microcode drains the FIFO
  on air. The per-FIFO sizes are negotiated with the microcode at core init ("txfifo mismatch: ucode size %d driver size
  %d", code). The exact descriptor counts were not read out here.

### Key insert and the number of slots

`wlc_key_insert` (0x8606e4) validates the cipher (5..31) and the key index, then plumbs the key. Default/group keys use
indices **0–3** (`wlc_key_insert` rejects a default index above 3, code 0x860718). Pairwise keys are allocated by
`wlc_key_allocate` (0x85fd70), a first-free search over the key array at `wlc+0x29c` starting at index **4**; the callers
pass an end of **4+16 = 20** for a station and **4+128 = 132** for an access point — one pairwise key per associated
station (code 0x85fd40–0x85fd4c and 0x860794–0x8607a4). So the software key table is 0–3 default plus up to ~16 (STA) or
~128 (AP) pairwise slots. Each key's material is **eight 16-bit words** in the MAC shared memory (microcode side), and a
transmitter/receiver address is mapped to its slot through the hardware **RCMTA** (receive-address match table; "failed to
alloc RCMTA entry for RA/BSSID", code). The per-key packet-number counters live in the key structure (`wlc_key_iv_init` /
`wlc_key_iv_update`, 0x860c9c / 0x860db0). The size of the *hardware* shared-memory key table (as opposed to the software
array) was not separately confirmed.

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
  (0x860c9c / 0x860db0) run the packet-number counters. Indices 0–3 are group/WEP keys and pairwise keys run from index 4
  (up to ~16 for a station, ~128 for an AP); see "The CPU side of the same interface" above. This is unlike our single-slot
  fast path that writes `MAC_KEY` for one key at a time.
- **In-firmware supplicant.** `idsup` and `idauth` are **compiled-in modules** (build banner of both 7.95.49 and 7.95.61),
  so the four-way handshake, the PTK/GTK derivation and the group-key renewal run on the chip; the host only sees link
  events. In our stack this is `wpa.c` on the Pico today, to be moved into the chip (step 4 of
  [net-without-firmware.md](net-without-firmware.md)).

## Power saving and sleep

The firmware implements **PM2** fast power save (the `pm2_*`, `pm_dur` tunables are firmware strings; the broadcast-miss
rate below is measured):

- It tells the AP it is asleep, then wakes for each beacon, reads the TIM to see whether anything is buffered for it, and
  sends a PS-Poll (`_wlc_pspoll_timer`, "no ACK from %s for PS-Poll") or stays awake for APSD traffic.
- Between beacons it shuts the receiver and radio off after an idle delay and sleeps the CPU (the delay/return tunables are
  `pm2_radio_shutoff_dly`, `pm2_sleep_ret`; it tracks awake time in `pm_dur`). That "radio and CPU off between beacons" is a
  **CPU** action driven by these timers, not a microcode one — the microcode only naps and keeps the TSF (see *The MAC
  microcode* above).
- There is Wake-on-WLAN (`wowl`, `wowl_pkt`, TCP keepalive offload `tko`) and a `deepsleep` path for longer idle.

pico-sdk leaves PM2 on by default, which is why a board in the default mode misses about 1 in 10 broadcasts
([modules/net/README.md](../modules/net/README.md), measured). Our own stack has **no** sleep — the receiver is always on.
This is the only route to battery operation and is item 4.

## Joining and roaming

- **Joining (code).** Scan (`scan` module, PFN preferred-network offload `pfn_*`), authenticate and associate
  (`assoc`/`auth` modules at 0x844000), then the in-firmware handshake. Open, WPA2, WPA3 (`sae`) and mixed networks are all
  handled, and protected management frames (`mfp`) — the things our bare client refuses.
- **Roaming (name-derived).** The firmware carries a full set of roaming *tunables* — `roam_off` to disable it, RSSI and
  transmit-failure triggers (`txfail_roamthresh`, `txmin_roamthresh`), a background-scan cadence (`roam_nfscan`,
  `fullroamperiod`, `roam_scan_piggyback`), and environment/motion heuristics (`roam_env_detection`,
  `roam_motion_detection`). These are iovar **strings** in the ROM; their presence shows a roaming engine is compiled in
  and configurable, but its logic was not traced in the disassembly here. Fast BSS transition is firmer: `fbt` is a
  compiled-in module (build banner, both 7.95.49 and 7.95.61). Ours does not roam at all; it stays until the signal is lost.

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

The LCN20 PHY is re-calibrated over the life of the connection. The evidence here is mostly the firmware's own
**names** (PHY function and tunable strings), not a traced code path; where something was actually measured on a board it
is marked so.

- **Periodic calibration (name-derived).** A `wlc_phy_watchdog` and a cadence of tunables (`cal_period`,
  `phy_percal_delay`, `rssi_activate_perical_watchdog`) name a periodic/RSSI-triggered calibration; the names show it
  exists, the logic was not read out.
- **Temperature (name-derived + measured).** `phy_tempsense` / `phy_sromtempsense` name an on-die temperature sense, and
  reading the sensor through `ROM_SENSE` (0x8738ac) was **measured** on a board; `gain_cal_temp` / `temp_comp_trloss` name
  a temperature compensation of TX gain. That the firmware *acts* on the sensor to re-trim gain is inferred from the
  names, not traced.
- **TX power (TSSI) (name-derived).** `wlc_lcn20phy_tssi_setup`, `wlc_lcn20phy_idle_tssi_est`,
  `wlc_lcn20phy_save_idletssi` are function-name strings for closed-loop power control off the TSSI detector; the allowed
  targets come from the CLM table (below). The loop's behaviour is from the names, not from reading the code.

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

**Better (for efficiency).** The "ours" column is no longer the old single-frame, copy-everything client of
[net-without-firmware.md](net-without-firmware.md): our work has split into two branches that each close part of the gap —
`chip-sockets-tight` (a pool and our own TCP/IP on top of the vendor firmware, lending its packets;
`modules/net/tcpip`, `modules/net/TIGHT.md`) and `chip-sockets-bare` (our own chip firmware `wmac.c` replacing the vendor
microcode; `examples/wifi_bare`, `modules/net/bare`). Neither is merged to the main branch yet.

| | vendor | ours now (by branch) |
|---|---|---|
| copies on receive | zero (DMA → pool buffer → bus) | **tight: zero/one** — the firmware's packet is lent and read in place (`tip_input`, `pool.c`); was three with lwIP |
| send path | queue, non-blocking, MAC retries | **tight: data kept in chip blocks, cut per segment** (no per-try host copy); **bare: on-chip retries in `wmac.c`** — the main loop no longer blocks for the ACK |
| acknowledgements on air | Block-Ack over a burst | **bare: per-frame ACK on our own microcode** (`wmac.c`); still one per frame, no Block-Ack |
| rate on a weak link | adapts from feedback | **bare: retry-count fallback 24→6→1** (`wmac.c`); not yet feedback-driven |
| contention | — | **bare: random backoff** added (measured: TX failures 51 %→16–18 %, ~11 % more delivered) |
| sleep | PM2 between beacons, radio off | never sleeps (neither branch) |
| air time for bulk | A-MPDU at HT rates (~145 ms/MB calc) | single frames (~450 ms/MB calc); no A-MPDU in either branch |
| calibration over time | periodic, temperature-tracked, TSSI power | oscillator + DC once at start |
| legality | CLM country/power limits | none |

**Worse (for our use):** it keeps ~130 KB of the chip's RAM that we could use for sockets and buffers (the pool work in
`TIGHT.md` quantifies the win — e.g. 8 sockets drop from ~170 KB to ~41 KB by lending firmware packets); it carries a
large feature set we do not need (p2p, fbt, wowl, aoe, the whole supplicant) that we cannot strip; the host cannot see or
change when a frame is sent or where a received one lands; and it is a black box for debugging. The "only the firmware
joins a mixed WPA/WPA2 network (TKIP broadcast) until our step 2" caveat is now **out of date**: the `chip-sockets-bare`
client already reads broadcast TKIP frames in a mixed network (it still refuses AES-less networks and only sends with
AES), measured against macOS/router/ESP32 APs over hours.

### Take over, ordered by use for efficiency

Status reflects the `chip-sockets-tight` and `chip-sockets-bare` branches, neither merged to main yet.

| # | idea | why | needs vendor code? | status |
|---|---|---|---|---|
| 1 | one pool buffer from the DMA to the host, a buffer per descriptor | removes 2–3 CPU copies per frame; biggest win | no | **done (tight):** `pool.c`, `tip_input` lend/read-in-place |
| 2 | non-blocking send queue, MAC does the retries, completion frees the buffer | main loop stops waiting for the air | no | **done (tight):** data in chip blocks, cut per segment; on-chip retries in bare's `wmac.c` (bare's send *queue* not yet committed) |
| 3 | let the MAC/microcode acknowledge and back off; wake the CPU once per frame | frees the 10 µs-deadline work from the CPU | a PSM program (ours) | **done (bare):** `wmac.c` does ACK, retries and random backoff on the chip |
| 4 | PM2-style sleep between beacons | only path to battery use | no, but needs a clock that runs while asleep | **not started** |
| 5 | rate control from transmit status; periodic temperature calibration | fewer retransmissions; stable over hours | no | **partial (bare):** retry-count rate fallback done; feedback-driven control and temperature calibration not |
| 6 | A-MPDU / Block-Ack (802.11n) | least air time for bulk | no; see `docs/80211n.md` | **not started** (studied on `chip-sockets-11n`) |

None of these require running vendor code; they are patterns to copy. Items 1–3 — the first for speed and power, and the
ones that do not touch the radio — are now substantially built across the two branches; items 4–6 remain.

## What is unknown (Wi-Fi)

- The size of the *hardware* shared-memory key table. The software key array is known (0–3 group, pairwise from 4, up to
  ~16 STA / ~128 AP; "The CPU side of the same interface"), and each key is eight 16-bit words, but how many the MAC
  shared memory physically holds was not separately confirmed.
- The microcode is now disassembled (see "The MAC microcode"), but it is read at the level of the registers and
  shared-memory words it touches, not a full function-by-function reconstruction; the meaning of many shared-memory words
  (`[0xaXX]`, `[0xbXX]` timers and flags) is inferred from use, not certain.
- The CLM blob's contents and format, and exactly how the power limit is applied per rate (role only, by rule).
- The firmware's counters for retransmissions and Block-Ack success are not read out here, so the vendor's own
  retransmission rate in our test conditions is not compared against our measured 834–935 transmissions per MB
  ([net-without-firmware.md](net-without-firmware.md)); doing so would need a board run reading the relevant iovar
  counters after a 1 MB transfer.
- Whether the inline crypto engine can decrypt short frames that never reach RAM by DMA (open in our own work too).
