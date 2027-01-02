# Our own Bluetooth controller: a study

Could we replace the vendor's Bluetooth **controller** program in the CYW43439 with our own, as we replaced the vendor's
Wi-Fi firmware? This is a study, mostly from reading. It builds on
[vendor-firmware-bluetooth.md](vendor-firmware-bluetooth.md) (the analysis of the vendor controller from a full ROM dump) and
on [registers.md](registers.md#bluetooth-cpu) (the baseband, radio, AES and timers, measured on boards). It answers five
questions: what runs where, whether our own code can run on that CPU at all, the ladder of options, what it would buy, and a
first experiment.

The short answer is that the most interesting option is **not hypothetical**: our own program already runs on the Bluetooth
CPU, drives the baseband directly, and speaks Bluetooth LE and classic with no vendor controller present. That was done in
`examples/ble_bare` and `examples/classic_bare` (now in the history; see [What already exists](#what-already-exists)). The
open work is not "can we", it is "how far up", and the honest cost of carrying a real LE link layer next to Wi-Fi.

Each claim below is marked **read** (from the repo docs or source, or from the ROM analysis already written up), **measured**
(on a board, by earlier work, with the source named) or **guess**.

## 1. What runs where today

**The processor.** The Bluetooth side of the chip is a second **ARM Cortex-M3** with its own ROM, baseband, radio front end,
AES block, PL081 DMA, SP804 timers, RNG and watchdog, separate from the Wi-Fi Cortex-M3 (read,
[vendor-firmware-bluetooth.md](vendor-firmware-bluetooth.md); [chip-programs.md](chip-programs.md)). The host and the Wi-Fi
CPU reach all of it through the window at `CYW_BT_WINDOW` = 0x19000000 (read, [registers.md](registers.md#bluetooth-cpu)).

**Clock.** A PLL off a 37.4 MHz reference; the ROM runs the CPU at 48 MHz and arms a 1 s watchdog. The clock can be changed
while the CPU runs; 120 MHz worked on both test boards, 136 MHz crashed (measured, [registers.md](registers.md)).

**RAM.** Two ranges, confirmed both by the ROM's own reset-time range check and by our loader:

| range (BT CPU) | size | note |
|---|---:|---|
| 0x200000–0x220000 | 128 KB | data RAM; the ROM's initial SP is 0x200400 (top of the first page) |
| 0xd0000–0xd8000 | 32 KB | "patch RAM"; the vendor code block lands here (see below) |

(read: the ROM marks exactly these two ranges as RAM at reset; our own build uses 0x200000 for the program and 0xd8000 for a
second section, `firmware/base/bt.ld`, `include/cyw/box.h`.) The ROM itself is a mask ROM below ~0x100000, used up to about
0x8f200 (read).

**The vendor patch file.** `$PICO_SDK_PATH/lib/cyw43-driver/firmware/cyw43_btfw_43439.h`. Its version string is
`CYW4343A2_001.003.016.0065.0000_..._dl_signed` — so the Bluetooth core is the 4343 (A2 silicon) design reused in the combo,
and the image is **signed** (the "`_dl_signed`" suffix; see the integrity note below). The file is 6 970 bytes. Parsed as the
loader parses it (an Intel-HEX-style binary: length, 16-bit address, type, data; type 4 sets the high address word, type 1
ends), it is **30 write records, 6 746 data bytes**, into five ranges of the Bluetooth CPU's address space:

| range (BT CPU) | size | what it is (read) |
|---|---:|---|
| 0x0d0200–0x0d0f90 | 3 472 B | the patch **code**: Thumb-2, delivered as 14 fixed pieces (thirteen of 251 B, one of 209 B) |
| 0x21e000–0x21e042 | 66 B | `BRCMcfgS` — a 0x32-byte config header; carries version and a board/crystal descriptor, points at the data block |
| 0x21f000–0x21fc80 | 3 200 B | `BRCMcfgD` — the config **data**: a register-init list, radio/power tables, and the patch-install table |
| 0x2038d4 | 4 B | a pointer, set to the `BRCMcfgS` header at 0x21e000 |
| 0x204164 | 4 B | `BT_HOOK`, set to a ROM entry (odd = Thumb) that applies the config and brings the controller up |

So of the five ranges only one is executable code; the two `BRCM…` ranges are Broadcom configuration, not instructions.

**What the config block actually contains** (read, parsed here as `[u8 item][u8 group][varint len][data]` entries; this is
the kind-and-size breakdown, which RULES allow, not the vendor's bytes):

- **group 03** — a handful of small records: the board descriptor string (`SDIO 37_4M wlbga BU RPI`), a crystal/PLL table, a
  radio-setup record and small flags. This is the "who am I / how is the board wired" configuration.
- **group 07** — the **radio / power / rate tables**: several arrays of per-rate, per-step values (two ~437-byte tables, two
  ~127-byte tables, plus smaller ones). These are the Bluetooth equivalent of the Wi-Fi side's power-per-rate tables. Like
  those, they are *data* (lists of facts about the hardware), not logic.
- **group 01** — the **patch-install table** and a few init values. Its sixteen `item 0x33` records each begin with a target
  address and a length and are followed by a 32-byte blob; thirteen point at 251-byte code pieces, one at the 209-byte piece,
  and two at the two 4-byte pointer writes. The 32-byte blobs are **not** plain SHA-256/MD5/SHA-1 of the referenced bytes
  (checked), which — with the `_dl_signed` version string — is consistent with a per-piece signature or keyed digest (guess).
  There are also `item 0x02`/`item 0x03` init records and one `item 0xfe` end marker.

This refines the earlier write-up's "type 40 / type 1 / type 0-2" reading: same mechanism (a config-driven ROM patch table,
not the Cortex-M FPB), described here by what each group is *for*.

**How it is loaded and started** (read, `pico/bus/cyw_hci.c`, mirrored in `python/cyw.py`):

1. The host publishes an HCI buffer address in Wi-Fi RAM at `CC_BT_BUFFER` (0x18000d68) and powers the path into Wi-Fi RAM
   and the Bluetooth core (`BT_WLAN_PWRUP` 0x640894 = 3).
2. It writes all records into Bluetooth memory over the bus, **`BT_HOOK` (0x204164) last**. The Bluetooth ROM's idle loop
   calls the function at `BT_HOOK` when it is non-zero; that entry reads the config pointer at 0x2038d4, registers the config,
   re-enters the boot continuation, and the normal init now runs *with the config present* (read, from the ROM).
3. The host waits for `CC_BT_CTRL.FW_READY` (bit 24), set about **0.29 s** after start (measured), then sets `HOST_READY` and
   `WAKE_BT`, waits for `AWAKE`, and services the HCI rings. From then on it is an ordinary HCI controller.

**Does the controller run from ROM alone, without the patch?** Not as a usable HCI controller (read). The ROM's normal init
is *gated on the config being registered through `BT_HOOK`*: the idle loop only continues into the boot path after the hook
runs, and the hook is what the patch installs. Without the patch the CPU sits in the ROM idle loop; `FW_READY` is never set;
no HCI buffers are published. The transport itself (the 0x360000 mailbox and its IRQ) *is* in ROM, and the HCI/Link-Manager
core is in ROM — but they are started by the configured boot path, and the radio/power tables and board descriptor the link
layer needs are in the config, not the ROM. So "ROM alone" gives a CPU you can hook, not a controller that answers HCI. That
is exactly the foothold the next section uses.

## 2. Can our own program run on the Bluetooth processor?

**Yes, and it is proven.** There is a documented, exercised way to load and start our own code on the Bluetooth CPU, and we
already ship it:

- The **same hook the vendor uses.** `firmware/base/bt_loader.S` is a tiny Thumb stub. The host writes it into the 32 KB
  page at 0xd8000, points `BT_HOOK` at it, and the ROM idle loop calls it. The stub masks interrupts, stops the SysTick,
  clears a pending PendSV, turns the watchdog off, and then spins on a mailbox word at 0x6fffc0 waiting for the host to finish
  writing the real program into RAM at 0x200000; when the host writes `CYW_BT_GO` it loads SP and the reset vector from
  0x200000 and branches in (read, `bt_loader.S`, `python/cyw.py` `bt_load()`, `include/cyw/box.h`).
- **What the ROM checks on this path: nothing.** `BT_HOOK` is a bare function pointer the idle loop calls; there is no
  signature or checksum on code reached through it (the signed-config integrity check lives in the *config-apply* path we are
  bypassing). This is the same door the vendor patch walks through — we simply put our own program behind it.
- **Vendor write/read-RAM HCI commands also exist** (read): `FC4C` writes controller RAM and `FC4D` reads it, with the
  running vendor firmware as host. They are a second way to poke RAM, but they need the vendor firmware up, and on our chip
  the read command is refused for every address (status 0x12; measured, `tests/bt_ram.py`, `docs/tests.md`). The `BT_HOOK`
  loader is the one we use and the one that does not need any vendor image.

**What memory we would have:** the full 128 KB at 0x200000 plus 32 KB at 0xd8000, minus a 4 KB stack — i.e. the same 160 KB
the vendor controller has, because our program replaces it outright (read, `bt.ld`). When our program runs, the vendor
controller is not running; the two are mutually exclusive on that CPU.

**What we can reuse from the ROM:** little, safely. The ROM's functions assume its RTOS, its RAM layout and its tasks, so
calling them from our own program is risky (read, [vendor-firmware-bluetooth.md](vendor-firmware-bluetooth.md#what-our-own-controller-could-reuse-from-the-rom)).
What is worth far more is the **hardware**, which we reach directly and which is documented register by register in
[registers.md](registers.md#bluetooth-cpu): the LE and classic baseband state machines, the radio tune/power registers, the
AES block, the RNG, the DMA and the timers. Those were exercised *without* the vendor firmware, which is why we trust them.

## 3. The ladder of options

From cheapest/safest to most ambitious. None of (a)-(d) writes OTP; a board is restored by reloading (see §5).

### (a) ROM alone, no patch
- **Gives:** a Bluetooth CPU you can hook and take over (the foothold for (c)/(d)).
- **Costs:** almost nothing.
- **Risk:** none to the board. But it is **not a working controller** (see §1): no HCI, no link layer comes up by itself.
  Useful only as the launch point for our own code, not as a product state.

### (b) The ROM controller with OUR configuration and small patches of our own
- **Gives:** the vendor's certified controller behaviour (classic + LE, flow control, the ROM's fixes) but with *our* config
  block — our board/crystal descriptor, our register-init list, our radio/power tables — and optionally one or two small code
  pieces of our own installed through the same patch table.
- **Costs:** we must build a valid `BRCMcfgS`/`BRCMcfgD` pair. The tables (group 03/07) are data we can author; the
  patch-install table (group 01) is the hard part, because the 32-byte per-piece blobs look like **signatures** over signed
  content (§1). Writing new *code* pieces that the signed-config path will accept is likely blocked by that integrity check;
  writing new *configuration values* (power/rate tables, descriptor) is more plausible because they are data the init path
  consumes. Unclear until tried which fields the ROM validates.
- **Risk:** low to the board (no OTP, reload to recover), but **high uncertainty of success** for code patches, and it keeps
  us dependent on the vendor ROM's behaviour and on not tripping its checks. This option buys the least independence for the
  most fiddly work. **Not recommended as a goal**, though authoring our own *power/rate/config tables* for an otherwise-vendor
  controller could be a worthwhile narrow experiment (it is the Bluetooth twin of what we already do on the Wi-Fi radio).

### (c) Our own link layer for Bluetooth LE on that processor
This is the real prize, and **it has been done at small scale already** (see [What already exists](#what-already-exists)).
Our program runs on the Bluetooth CPU, arms the baseband, and the hardware does the air work:

- **Advertising / scanning / connections.** The baseband transmits one packet and listens for the answer, fills in the
  NESN/SN bits, retransmits until acknowledged, and **answers a good packet by itself 151 µs later** — so the tight 150 µs
  inter-frame timing is the *hardware's* job, not ours (measured, `BT_LE_START` in [registers.md](registers.md)). Our program
  does not have to meet 150 µs in software; it sets the access address, CRC init, channel and whitening index, picks the
  channel for each event, schedules advertising and connection events against the native clock, numbers and queues packets,
  and runs the connection state machine. `examples/ble_bare` did exactly this in ~440 lines of link layer.
- **Channel hopping** we compute (the unmapped/used channel map and hop increment); the radio tunes where we tell it
  (`BT_LE_CHANNEL`, `BT_LE_WHITEN_INDEX`). **CRC and whitening** are the hardware's.
- **AES-CCM.** The hardware AES block (0x318354…, `BT_AES_*`) runs one block in ~13 µs after `BT_RADIO_WAKE`, with the RNG at
  0x352600 for nonces/keys (measured). The LE packet counter / nonce discipline is ours to maintain in software; `ble_bare`
  did *not* implement encryption (it refused pairing), so CCM on our own link layer is **unbuilt** and is the main crypto
  gap for a real device.
- **The interface to our host.** Two good choices. (i) Keep HCI: our link layer answers the same HCI ring protocol the vendor
  controller does, so BTstack on the Wi-Fi CPU talks to it unchanged — most compatible, but it carries HCI's copies and
  framing. (ii) **No HCI at all:** because our host (BTstack or our own GATT) also runs inside the chip, our link layer can
  hand ATT/L2CAP payloads straight to it through shared RAM, skipping HCI entirely. `examples/ble_bare` took the second road —
  the link layer called into `gatt.c` directly through a shared struct in Wi-Fi RAM — and that is the efficient shape for a
  single-purpose device. HCI is the right boundary only when we want an off-the-shelf host stack or the Pico as HCI host.
- **Gives:** full control of the LE air interface, our own power/channel policy, and a direct path from radio to application
  with no HCI copies; independence from the vendor file for LE.
- **Costs / loses:** the certified controller behaviour, **classic Bluetooth** (unless we also carry the classic state
  machine — `classic_bare` showed it is possible but it is a second large body of work), the ROM's accumulated fixes, and we
  own every corner case (multiple connections, feature exchange, DLE, PHY update, robust encryption). `ble_bare` was one
  connection, peripheral only, 1 Mb/s, ≤20-byte values, no notifications, no security.
- **Risk:** to the board, none beyond (a). To the schedule, real: a *complete* LE controller is a lot of software (see §5).

### (d) Raw radio use of the Bluetooth radio for other protocols
- **What the Bluetooth radio can do:** it is a 2.4 GHz **GFSK** transceiver. We already send and receive raw 1 Mb/s GFSK
  packets with a chosen frequency, access address and CRC through it (`cyw_bt_air_*`, `pico/bus/cyw_bt_air.c`; measured), and
  standard LE advertisements. LE 2 Mb/s is within the same family. LE **Coded PHY** (long range) is *not* offered by this
  radio — interestingly, we got it instead on the **Wi-Fi** radio (`examples/ble_long_range`, measured).
- **802.15.4 (Zigbee/Thread)** uses **O-QPSK/DSSS**, a different modulation the Bluetooth GFSK radio does not do. In this
  project 802.15.4 was built on the **Wi-Fi** radio, not the Bluetooth one (`modules/ieee802154`, with the Wi-Fi CPU at
  160 MHz and the MAC's PSM detecting frame starts; measured, Thread/Zigbee/Matter ran). So for Zigbee/Thread the Bluetooth
  radio is the wrong tool; the Wi-Fi radio is the one within reach (read/measured).
- **Gives:** the Bluetooth radio as a bare GFSK link for our own 2.4 GHz protocols while the Wi-Fi radio does something else —
  a genuine *two-radio* chip. **Costs/risk:** antenna sharing (§4) and no standard-protocol guarantees.

## 4. What it would buy concretely

**Antenna sharing decided by one program that knows both schedules.** This is the strongest concrete win. Today the antenna
switch is in the Wi-Fi MAC and the rule is one line: the antenna follows the Wi-Fi receiver; **Wi-Fi never gives way**
(read, [own-firmware.md](own-firmware.md#bluetooth-next-to-wi-fi)). That costs Bluetooth ~32 dB whenever Wi-Fi holds the
antenna, so across a room a connection cannot survive a long transfer (measured/calculated, same section). The vendor splits
arbitration between the two firmwares and the MAC microcode, and the Bluetooth side "asks for nothing" — the Wi-Fi side reads
the Bluetooth core's activity (read, [vendor-firmware-bluetooth.md](vendor-firmware-bluetooth.md#coexistence-with-wi-fi)). If
*we* own the Bluetooth program, **one scheduler knows both timelines**: it knows exactly when its own connection event falls
and on which channel, so it can ask the Wi-Fi side for the antenna for that short window and release it, instead of the Wi-Fi
side guessing from register reads. That is the clean fix for "Bluetooth drops during long Wi-Fi transfers across a room", and
it is only possible if both schedules live in code we control.

**Power and size.** Our own LE link layer can put the radio to sleep on our schedule and pick power per event from our own
tables, as the Wi-Fi side already does. No firm numbers exist yet — LE radio-on time next to Wi-Fi was explicitly *not*
measured (read, own-firmware.md). So this is a plausible gain, not a measured one.

**Independence from a vendor file.** Option (c) removes the 6.7 KB vendor patch from the Bluetooth path entirely for
LE-only devices. For the project's stated aim — full control of the chip — that is the point.

**What it would lose:** classic Bluetooth (unless separately built), the certified/qualified controller behaviour, the ROM's
fixes, and robustness that the vendor accumulated (flow control limits, many connections, the full LE feature set). For a
single-purpose LE peripheral these losses are acceptable; for a general Bluetooth device they are not. A sober plan keeps the
**vendor controller as the default** for products and our own controller as the experiment/efficiency path, exactly as the
Wi-Fi side treats the vendor firmware as a yardstick.

## 5. A recommended first experiment, and honest size estimates

**The board-safe rule.** Nothing here writes OTP; the Bluetooth core is taken over only through `BT_HOOK`/`CYW_BT_GO` in RAM,
and a board is restored by a power cycle and reloading (read; this is how `bt_load()` already works every run). Bluetooth only
between our own Picos, never the Mac.

**Recommended first experiment (small, answers a question reading cannot):** *measure a minimal own-LE-controller event
cost next to Wi-Fi.* Run the `ble_bare`-style LE link layer on the Bluetooth CPU **beside our own Wi-Fi firmware**, with a
second board as the central, and have the Bluetooth program report, per connection event, the radio-on time and the event's
channel, while a 1 MB TCP transfer runs. This is the one number own-firmware.md marks as not measured ("How long the Bluetooth
radio itself is on is not measured"), and it is the input the coexistence decision in §4 needs. The scaffolding mostly exists:
`tests/bt_core` was written to run the `ble_bare` device next to the connected Wi-Fi firmware and measure both radios (read,
commit d5533e3), and `tests/bt_ram` measures free RAM. Reading cannot give the radio-on time; a short board run can. It takes
one board (home Wi-Fi as peer) plus a second Pico as the LE central, for a few minutes. The monitor program builds clean today
(built as a by-product of this study).

A good **zeroth** check, even cheaper and already effectively shown: confirm that with *no* vendor patch loaded, the
controller does **not** reach `FW_READY` (i.e. ROM-alone is inert), and that our own program then starts through `BT_HOOK`.
The second half is demonstrated every time `bt_load()` runs; the first half is a one-line read of `CC_BT_CTRL` after powering
the core without downloading the patch.

**Size estimates, by comparison with the Wi-Fi side's history in this repo.** Take these as order-of-magnitude (guess,
anchored to real line/byte counts in this tree):

- **Option (b), our config/small patches:** the *data* part (board descriptor + power/rate tables, authored as a header like
  the Wi-Fi radio tables) is small — a few KB of tables and a short builder, comparable to `tools/chan_tab.py` and the radio
  table headers. The *code-patch* part is probably **blocked** by the signed-config check, so budget ~0 useful code there. Net:
  a small, uncertain experiment, not a firmware.
- **Option (c), our own LE link layer:** `examples/ble_bare` was about **440 lines** of link layer + ~250 of GATT for a
  one-connection, no-security peripheral — call it ~5-7 KB of code. A *product-grade* LE controller (encryption/CCM with a
  correct packet counter, feature exchange, data-length and PHY update, connection parameter handling, several connections,
  and either a clean HCI face or a clean no-HCI face to our host) is a different animal. By analogy with the Wi-Fi side — where
  "our own firmware" grew from a bare join to the full `CYW_NET_BARE`/`CYW_NET_TIGHT` stack over many commits and is measured
  in the tens of KB — a credible LE controller is a **multi-week, ~15-30 KB** effort, dominated by encryption and the LE
  control procedures, not by the air timing (which the hardware gives us for free). Classic Bluetooth on top (the
  `classic_bare` road) is a second comparable body of work.

**Recommendation.** The independence and especially the **antenna-coexistence** win in §4 are real and are reachable *only*
with our own Bluetooth program, and the hard part (150 µs air timing, CRC, whitening, auto-ack, hopping mechanics) is done in
hardware and already exercised. The sensible path is: keep the vendor controller as the default; pursue **option (c)** as the
experiment, starting from the existing `ble_bare`/`bt_core` code; make **encryption (AES-CCM with a correct counter)** the
first real milestone, since it is the one missing piece for a usable device; and use the first experiment above to get the
radio-on number that decides whether a single-scheduler antenna policy is worth building. Option (b) is not worth pursuing as
a goal; option (d) is attractive for *our own* 2.4 GHz protocols but note that Zigbee/Thread belong on the Wi-Fi radio, not
this one.

## What already exists

These are in the project history (removed from the working tree in the layout change, commit 682c6c6; the radio modules are
noted as last present in 284eb92). They are the evidence that option (c)/(d) work:

- **`examples/ble_bare`** — a full Bluetooth LE peripheral (advertising, one connection, L2CAP/ATT, LMP control procedures)
  as *our own link layer* on the Bluetooth CPU, no vendor controller. Connected to phones-style centrals and a Windows PC;
  5-7 % of connection events missed and recovered (measured, its README). No security.
- **`examples/classic_bare`** — the same for classic Bluetooth: inquiry/page scan, one connection as peripheral, L2CAP echo;
  found and connected by a Windows PC and a second board in every try (measured). No pairing/encryption.
- **`examples/ble_long_range`** — LE Coded PHY on the **Wi-Fi** radio (the Bluetooth radio cannot do it).
- **`modules/ieee802154`** + `examples/{ieee802154,zigbee,thread,matter,sniffer}` — 802.15.4 on the **Wi-Fi** radio; Thread
  and Zigbee ran (measured).
- **`tools/monitor` + `python/cyw.py` `bt_load()` + `firmware/base/bt_loader.S`** — the live mechanism that loads and starts
  an arbitrary program on the Bluetooth CPU through `BT_HOOK`. This is current, in the working tree.

## What is unknown

- Whether the signed-config integrity check (the 32-byte per-piece blobs) can be satisfied for **our own** code pieces, or
  whether only the *data* tables of option (b) can be changed. Not tried.
- The LE radio-on time per connection event next to Wi-Fi — the number the antenna-coexistence decision needs (the first
  experiment above).
- The exact Bluetooth-activity lines the Wi-Fi PHY samples for coexistence, and whether reading the Bluetooth core's
  `BT_RADIO_*` registers from the Wi-Fi CPU is safe while our own Bluetooth program runs (own-firmware.md flags that some of
  these reads can hang the bus while the block is off).
- Everything `ble_bare` left out for a real device: AES-CCM with a correct packet counter, feature/DLE/PHY procedures, more
  than one connection.
