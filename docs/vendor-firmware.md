# The vendor firmware of the CYW43439

This is a reading of the firmware that Infineon (Cypress, Broadcom) ships for the CYW43439, the Wi-Fi and
Bluetooth chip of the Pico W. We run our own stack on the chip's CPU (see [net-without-firmware.md](net-without-firmware.md)
and [modules/net](../modules/net)), and we want full control over the packet pipeline. So the question here is not "how do we
use the driver", but "how does the vendor use the hardware, and what does it do well that we should copy".

Nothing of the vendor's code, microcode or tables is reproduced. What is given are addresses, sizes, the names the vendor's
own strings carry, and the order and meaning of things, so that every claim can be checked in the disassembly. Each claim
says how it is known:

- **measured** — confirmed on a board, here or in [registers.md](registers.md);
- **code** — read from the firmware's own code or data, not separately tested;
- **earlier** — a result from the first pass over these images (recorded in the task), not re-derived here;
- **guess** — an assumption, marked as such.

The detail is in two companion documents:

- **[vendor-firmware-wifi.md](vendor-firmware-wifi.md)** — the life of a received and a sent packet, the split between CPU,
  microcode and hardware, keys and crypto, power saving, joining and roaming, the access point, calibration, the bus
  protocol, the radio start and channel change, and a comparison with our own stack.
- **[vendor-firmware-bluetooth.md](vendor-firmware-bluetooth.md)** — the Bluetooth ROM patch: how it is loaded, what it
  changes, the HCI transport over the shared bus, and coexistence with Wi-Fi.

802.11n aggregation is only sketched here; it is studied in depth on branch `chip-sockets-11n` and will be written up in
`docs/80211n.md`.

## Three processors, one chip

The hardware this firmware drives is three processors and a radio (measured, and [registers.md](registers.md)):

| processor | what it is | what runs on it |
|---|---|---|
| **Wi-Fi CPU** | an ARM Cortex-M3 at `CM3_BASE`, 96 MHz | the Wi-Fi firmware (this document). Our own chip programs run here instead |
| **MAC (d11) PSM** | a small 16-bit processor inside the Wi-Fi MAC | the MAC microcode: the 10 µs-deadline parts of 802.11 (acknowledge, backoff, PLCP). See [psm.md](psm.md) |
| **Bluetooth CPU** | a second ARM core at `CYW_BT_WINDOW` (0x19000000 from the Wi-Fi side) | the Bluetooth ROM plus the downloaded patch |

The Wi-Fi CPU and the Bluetooth CPU share the chip's RAM window and the one antenna; coexistence is arbitrated in
firmware and in the MAC (see the Bluetooth document). The host (the RP2040) reaches everything over one gSPI bus.

## The firmware images

There are two Wi-Fi-CPU images in this study (strings, **code**):

| image | version | resident code (`text`) | note |
|---|---|---:|---|
| `w.raw` | 7.95.49, FWID 01-c51d9400, ucode 1043.2162, built 2021‑11‑29 | 79 736 B | Wi-Fi only; this is the image pico-sdk loads by default |
| `wb.raw` | 7.95.61 | 86 356 B | Wi-Fi with the extra glue used when Bluetooth runs too |

`wb.raw` is a newer build (7.95.61 vs 7.95.49) and carries about 6.6 KB more resident code. Both run on the Wi-Fi CPU;
the Bluetooth *controller* code is a separate download to the Bluetooth CPU, described in the Bluetooth document. The
addresses below are for `w.raw` unless noted.

The Wi-Fi-only image names its own build string (**code**, `w.str` 0x36ab2): ROM offload (`roml`), the SDIO/gSPI transport
(`sdio`), a guaranteed packet pool (`g-pool`), Wi-Fi Direct (`p2p`), an in-firmware supplicant and authenticator (`idsup`,
`idauth`), packet filtering, ARP/keepalive/TCP offload (`aoe`, `keepalive`, `tko`), antenna diversity (`swdiv`), fast
save/restore (`srfast`), Bluetooth coexistence (`btcx`), fast BSS transition / 802.11r (`fbt`), protected management
frames (`mfp`), and WPA3 (`sae`). Most of this is dead weight for our use; the list is a map of what the firmware carries.

## Memory and image layout (code)

The Wi-Fi CPU has a 640 KB mask ROM at 0x800000–0x8a0000 and RAM that starts at 0. The firmware file is loaded to RAM at
address 0 and is laid out in six parts (from `an.py`'s section table, which matches the image; **code**):

| part | range in `w.raw` | size | what it is |
|---|---|---:|---|
| `text` | 0x00080–0x137f8 | 79 736 B | resident code: the RAM half of the firmware |
| `ro` | 0x137f8–0x15c91 | 9 369 B | resident read-only data and strings |
| `data` | 0x15c94–0x15fbc | 808 B | initialised variables |
| `bss` | 0x15fbc–0x1669c | 1 760 B | zeroed variables |
| `init` | 0x1669c–0x2b6fc | 86 112 B | start-only code and tables |
| `init2` | 0x2b6fc–0x36a8c | 45 968 B | mostly the MAC microcode (at 0x2b87c, ~44 KB) |

`init` and `init2` together, about **132 KB**, are used once while the chip starts and then handed back to the heap
(earlier; the task records this and the microcode offset). The microcode is copied into the MAC's own program memory during
the start and does not stay in the CPU's RAM. So of the ~219 KB image, only ~92 KB (`text`+`ro`+`data`+`bss`) stays
resident on the CPU, next to the ROM. About 77 KB of the whole image is constants (earlier).

### ROM and RAM together

Most of the firmware's logic lives in the ROM (655 KB); the resident `text` is the part that the vendor changed or added
after the ROM was frozen. Two mechanisms join them (measured + code):

- **ROM patches.** `SOCSRAM_PATCH_CONTROL` (0x18004028) turns on a table that replaces 8‑byte blocks of ROM with RAM
  contents; the firmware fills the table and enables it during the start (measured, firmware 0x17016/0x1702a; see
  [registers.md](registers.md) Memory). There are **76** such patches (earlier). A patch either fixes a few instructions in
  place or redirects a ROM routine to a replacement in `text`.
- **Stubs and direct calls.** Where a ROM routine needs to call into RAM, it reads a pointer from a low fixed table and
  jumps through it (the `full.py` "stub" pattern). `mods.py` uses these links, the patch targets, and direct ROM→RAM calls
  to place each resident function into the ROM module it belongs to.

The ROM is organised in the usual Broadcom modules (from `mods.py`, anchored by strings and patch targets; **code**):
a C library and crypto at 0x800000, the HND RTE at 0x806000, the bus/SI/PMU at 0x80d000, offloads at 0x813000, the `wl`
glue at 0x817000, the Wi-Fi core (`wlc`) at 0x81a000, then per-feature modules — AMPDU at 0x837000, AMSDU at 0x83ec00,
the access point at 0x83fa00, association/authentication at 0x844000, the `bmac` MAC driver at 0x84c000, BT coexistence
at 0x851800, channels/country at 0x856000–0x859000, events at 0x85b000, key management at 0x85e000, the LCN20 PHY at
0x86b000, SAE (WPA3) at 0x87d000, the supplicant at 0x885000, and the radio tables at the tail near 0x889000.

### Start, heap and stacks

- **Start.** On reset the CPU runs ROM start code, which the driver has pointed at the downloaded image. The start brings
  up clocks and the PMU, enables the patch table, copies the microcode into the MAC, sets up the packet pool and the DMA
  rings, and then frees the `init`/`init2` memory. `cyw_radio_start()` in our own code does the radio part of this by
  hand; see the radio section of the Wi-Fi document.
- **Heap.** One heap serves the CPU; the firmware reports "Heap Free: n (nK), Packet pool: n of N available" (code,
  `rom.str`). With the default pool the driver reports about 20 KB free after join (earlier / measured in
  [net-without-firmware.md](net-without-firmware.md)). Our own stack has ~285 KB free in the same chip because it does not
  carry any of this.
- **Packet pool.** A guaranteed pool (`g-pool`) of **50** buffers of **1920** bytes, **33** of them in a fixed 64 KB region
  at 0x70000 (earlier). The buffer count is set during the start and can be changed by a patch at `init` offset 0x169e0
  (the `var.py` tool does this to study the effect). The RX ring is re-posted from this pool in batches (`dma64`'s
`dma_rxfill` at a fill threshold, not a hardware self-refill).
- **Stacks and RTE.** The firmware runs on the HND "RTE" runtime (strings `rte_*`): a single main context with a
  hardware-interrupt → deferred-work (DPC) split, software timers, and a console. It is not a pre-emptive multitasking OS;
  long work is broken into timer callbacks. Details and the DPC are in the Wi-Fi document.

## What to take over first (summary)

The full reasoning and a per-item table are in each document. Ordered by use for efficiency (less time on air, fewer
retransmissions, sleep, fewer copies); the status is from the `chip-sockets-tight` and `chip-sockets-bare` branches,
neither merged to main yet:

1. **One buffer from the air to the host** — the firmware's RX DMA writes each frame straight into a pool buffer and the
   hardware has already decrypted it; the CPU does not copy the payload. **Done on `chip-sockets-tight`**: our pool lends
   the firmware's packet and reads it in place (`tip_input`, `pool.c`), where lwIP copied three times. (Wi-Fi doc,
   "Receiving".)
2. **A send queue that does not block the main loop** — the firmware hands a finished frame to the DMA and moves on; a
   completion interrupt frees it. **Done on `chip-sockets-tight`** (data kept in chip blocks, cut per segment) and on
   `chip-sockets-bare` (`wmac.c` retries on the chip); bare's send *queue* is not committed yet. (Wi-Fi doc, "Sending".)
3. **Let the MAC acknowledge and back off** — the microcode answers within the 10 µs deadline and does the random backoff,
   so the CPU is free during a frame. **Done on `chip-sockets-bare`**: our own `wmac.c` runs on the chip and does the ACK,
   retries and random backoff (measured). (Wi-Fi doc + [psm.md](psm.md).)
4. **Sleep between beacons (PM2)** — the firmware tells the AP it sleeps, wakes for the beacon, and shuts the radio off in
   between. **Not started**; we never sleep. This is the only path to battery use. (Wi-Fi doc, "Power saving".)
5. **Rate control from transmit feedback**, and **periodic calibration tied to temperature** — the firmware adapts the rate
   to the link and re-calibrates as the chip warms. **Partial on `chip-sockets-bare`** (retry-count fallback 24→6→1);
   feedback-driven rate and temperature calibration are not done. (Wi-Fi doc, "Rate" and "Calibration".)

## What stays unknown (summary)

- The exact number of hardware key slots and the MAC shared-memory key table layout (Wi-Fi doc).
- The 44 KB of MAC microcode is now disassembled (Wi-Fi doc, "The MAC microcode"), read at the level of the registers and
  shared-memory words it touches; the meaning of many of its shared-memory words (timers, flags) is still inferred from
  use, not certain.
- The contents and format of the CLM (country/power) blob beyond its role.
- Most of the Bluetooth ROM that the patch calls into; we see the patch, not the ROM it extends.

Per-area unknowns are listed at the end of each document.
