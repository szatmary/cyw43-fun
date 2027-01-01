# The vendor Bluetooth firmware

The Bluetooth controller of the CYW43439 is a second ARM CPU with its own ROM, radio baseband, AES block, DMA and
timers, all reachable from the Wi-Fi CPU and the host through the window at `CYW_BT_WINDOW` = 0x19000000. The vendor
ships the controller as a **patch to that ROM**, downloaded at start. Read [vendor-firmware.md](vendor-firmware.md) for the
evidence markers and the no-reproduction rule. The register names and nearly all the measured behaviour of the baseband
are in the Bluetooth sections of [registers.md](registers.md); this document is about the firmware that drives them.

The patch file is `$PICO_SDK_PATH/lib/cyw43-driver/firmware/cyw43_btfw_43439.h`. Its own version string is
`CYW4343A2_001.003.016.0065.0000` (code): the Bluetooth core identifies as a CYW4343 (A2 silicon), so the controller is
the 4343 design reused in the combo, separate from the Wi-Fi side's 7.95.x.

## How the patch is loaded and applied

The patch is a small Intel-HEX-style binary: a length-prefixed version string, a record count, then records of
`[bytes][16-bit address][type][data]` with type 0 = write, 4 = set the high 16 bits of the address, 1 = end (the format
read by pico-sdk's `cybt_fw_download`, which the project mirrors in `tools/bt_loader.py` / `firmware/base/bt_loader.S`). Parsing the
whole file (private tool `bt_parse.py`) gives **30 write records, 6 746 bytes**, into five ranges of the Bluetooth CPU's
address space (code; host/Wi-Fi add 0x19000000):

| range (BT CPU) | size | what it is |
|---|---:|---|
| 0x0d0200–0x0d0f90 | 3 472 B | the patch **code**: 16 ARM Thumb-2 functions (disassembled, below) |
| 0x21e000–0x21e042 | 66 B | `BRCMcfgS` — the small config header, points at the block below |
| 0x21f000–0x21fc80 | 3 200 B | `BRCMcfgD` — the config **data**: board/crystal descriptor, register-init list, and the patch-install table |
| 0x2038d4 | 4 B | a pointer, set to 0x21e000 (the `BRCMcfgS` header) |
| 0x204164 | 4 B | `BT_HOOK`, set to 0x0005f7ed (a ROM entry, odd = Thumb) |

So only one of the five ranges is executable code; the two `BRCM…` ranges are Broadcom configuration, not instructions (the first round called them "code/data" — corrected here).

The sequence the driver follows (code, `cybt_shared_bus_driver.c`):

1. Power up the path into Wi-Fi RAM and the Bluetooth core (`BT_WLAN_PWRUP` 0x640894 = 3, measured).
2. Write all the records into Bluetooth memory over the bus.
3. `BT_HOOK` (0x204164) is the last meaningful write. The Bluetooth **ROM idle loop calls the function at `BT_HOOK` if it
   is non-zero** (measured, [registers.md](registers.md)); the firmware points it at a ROM entry (0x5f7ec) that, with the
   pointer at 0x2038d4 → the table at 0x21e000, applies the patch and brings the controller up. So the patch does not
   overwrite the ROM's reset vector; it hooks the existing idle loop, the same trick our own Bluetooth programs use.
4. The host then waits for `CC_BT_CTRL.FW_READY` (bit 24), which the firmware sets about **0.29 s** after start
   (measured). `CC_BT_CTRL.AWAKE` (bit 8) tells whether the controller is awake.

The config blocks (`BRCMcfgS` at 0x21e000, `BRCMcfgD` at 0x21f000) are the standard Broadcom "config download", not code.
The header carries the version and a board/crystal descriptor (a 37.4 MHz reference, a `wlbga` package, a Raspberry-Pi
build) and points at the data block; how the data block is actually walked is in *How the patch gets into effect* below.

## How the patch gets into effect (read from the ROM)

With the ROM in hand the mechanism is now traced end to end (addresses are ROM/RAM, **code** unless noted). The first
round guessed "four entries, FPB or a pointer swap"; both were wrong. The truth is Broadcom's **config-driven ROM patch
table**, and it does *not* use the Cortex-M FPB unit (there is no reference to the FPB at 0xe0002000 anywhere in the ROM).

**1. The hook.** The idle loop calls `BT_HOOK` if it is non-zero; the patch points it at the ROM routine **0x5f7ec**. That
routine reads the config pointer from the context struct at RAM 0x2038cc (`[+8]` = 0x2038d4, which the patch set to
0x21e000), saves it to a global at RAM 0x200444, clears the watchdog, and **re-enters the boot continuation at 0x220** —
so the normal init now runs with the config present.

**2. The header.** On that pass, 0x4ca8 reads the saved pointer, `memcmp`s the first 8 bytes against the literal
`BRCM``cfgS` (via 0x81ed8), and registers the config in a state struct at RAM 0x20062c. The `BRCMcfgS` block is a 0x32-byte
header that points at the `BRCMcfgD` data block at 0x21f000.

**3. The entries.** `BRCMcfgD` is a stream of typed entries `[u16][u8 type][u32 value]`, walked by the parser at 0x4d44
(driven from 0x5052 / 0x5304):
- **type 40 (0x28): 14 records**, one per 251-byte (0xfb) code slot at 0x0d0200, 0x0d02fb, 0x0d03f6, … 0x0d0ebf, each with
  two trailing words that look like a checksum over the slot (the checksum algorithm was not verified — *guess*). These
  declare/verify the patch code; they are **not** the "four" the first round reported.
- **type 1: call-at-init** — the parser `bx`es to the function (e.g. 0x0d03dd, 0x0d0509, 0x0d060d, 0x0d0679, 0x0d08f3,
  0x0d0c2d, 0x0d0c79, 0x0d0ebd). These run once while the config is applied; e.g. 0x0d03dd walks a connection object and
  calls the ROM's AFH/channel routines (0x76554, 0x76508, 0x448ba).
- **types 0/2: register a replacement** — through 0x4b28 → 0x4db2, which looks the entry's 16-bit **id** up in the ROM's
  patch-point id table at 0x86224 (ids seen: 0x102, 0x112, 0x321, 0x50, 0x100, 0x670, 0x20, 0x02, 0x300, 0x53 …) and
  stores the patch function pointer into a RAM dispatch table at **0x203dd8** (16-byte slots, up to four pointers each). A
  patchable ROM call-site consults that table by id at run time; 0x528e is the iterator over the registered ones.

**4. What each slot changes.** The 14 code slots are **shims**: each does a little work, then tail-calls (or falls into)
the ROM routine it extends. The ROM target of each is concrete even though the ROM has almost no symbols (subsystem names
are *guesses* from the call neighbourhood):

| slot (patch RAM) | tail-calls ROM | also calls (ROM) |
|---|---|---|
| 0x0d0200 | 0x059fc | 0x1b1e6 |
| 0x0d02fb | 0x6d086 | 0x8216a, 0x444d6, 0x44ed2, 0x4d9d6 (connection lookup) |
| 0x0d03f6 | 0x72b70 | 0x76554, 0x76508, 0x448ba, 0x50952 (AFH / channel map) |
| 0x0d04f1 | 0x0b1de | 0x4b588, 0x509cc, 0x6fdc0, 0x71020 |
| 0x0d05ec | 0x2950e | 0x170ba, 0x67b3a, 0x636a4, 0x0fe24, 0x81f6e |
| 0x0d06e7 | (returns) | 0x28ea2, 0x67ae0, 0x41972, 0x67c9c |
| 0x0d07e2 | 0x67c9c | 0x81f6e, 0x28ea2, 0x67ae0, 0x67c02, 0x41972 |
| 0x0d08dd | 0x37df0 | 0xee4a, 0x37d72, 0x265d6 |
| 0x0d09d8 | (returns) | 0xac7e, 0x37e80, 0x6bfca, 0x6b820, 0x40456, 0x36038 |
| 0x0d0ad3 | 0x211da | 0x57106, 0x5eda4, 0x17cf8, 0x0fd6a, 0x7ba6c |
| 0x0d0bce | 0x26d0e | 0xfbd2, 0xfc2c, 0x5d9b6, 0x26508, 0x08fd0 |
| 0x0d0cc9 | (returns) | 0x08ea4/08f50/08f58/08fb4/08fd0/08ffc (one helper family) |
| 0x0d0dc4 | 0x40e52 | 0x81f6e, 0x4dac6, 0x4be6a, 0x411e4 |
| 0x0d0ebf | 0x16f9c | 0x4674, 0x85f58, 0xae9c, 0xb310, 0x173f4 (the config framework itself) |

So the patch augments link-layer and connection handling (the 0x4xxxx / 0x67xxx / 0x7xxxx clusters — connection setup,
AFH, encryption start) rather than rewriting the controller. **Naming the exact ROM function behind each tail-call target
is a per-address tracing job across a symbol-less 590 KB ROM; the targets above are the concrete answer, the subsystem
labels are guesses.**

## The ROM at the CPU level: start, interrupts, scheduler, idle

The Bluetooth ROM was read over the bus window (0–0x8ffff, identical across four reads on two boards — **measured**; the
private tool is `btdump.py`, the bytes stay out of the repository) and disassembled (`arm-none-eabi-objdump`, Thumb-2). It
has almost no log strings, so everything here is read from the **code**; addresses are Bluetooth-CPU ROM.

- **CPU and vector table.** A standard ARM **Cortex-M**. The vector table is at ROM 0x0: initial **SP = 0x00200400** (top
  of data RAM), **reset = 0x1dc**, **NMI = 0x2b4**, the four fault handlers funnel to a common one at **0x2c0** (which
  saves MSP/PSP/PSR, calls the fault reporter at 0x9268 and then halts in a tight loop), **DebugMon = 0x2ba** (halt),
  **SVCall and PendSV both = 0x6ee0**, **SysTick = 0 (unused)**, then 16 IRQ vectors from offset 0x40.
- **Reset (0x1dc, code).** Masks interrupts (`cpsid i`), clears every NVIC enable/pending bit (ICER/ICPR at 0xe000e180),
  sets SP, paints low RAM with 0xefefefef, then runs the C startup at **0x44c** (copies init data from a table at 0x480,
  clears BSS) and the main at 0x574. A RAM-range check at 0x280 marks the RAM as **0xd0000–0xd8000** (the 32 KB patch RAM)
  and **0x200000–0x228000** (160 KB data RAM).
- **Interrupts (code).** Every IRQ vector is a uniform stub: `push {lr}` → `bl 0x6e54` (ISR-enter: bumps a nesting counter
  at RAM 0x201fdc) → the handler → `b.w 0x6e10` (ISR-exit: drops the counter and, if a higher-priority thread is now
  ready, pends a context switch). Several lines share one handler and demux by a small group number through **0x16cce**,
  which reads the radio/baseband **event block at 0x314000** (`BT_RADIO_EVENTS`) and dispatches per status bit — so the
  main interrupt source is the radio/baseband. A second block at **0x650000** is the wake/PMU source: its status is
  cleared by 0x5f814, which then calls the registered wake callback held in the context struct at RAM 0x2038cc (+0x18).
- **Scheduler and tasks (0x6ee0, in PendSV, code).** This is a **preemptive multitasking RTOS**, not the single-context
  loop the Wi-Fi CPU runs. The handler saves the running thread's PSP and {r4–r11} into its control block (TCB: +8 saved
  stack, +4 run count, +24 a per-thread word), takes the next thread off a ready list (current thread at RAM 0x201fe4,
  ready list at 0x201fe8), and returns to it in thread mode on the process stack. Tasks are real threads with their own
  stacks; the host's HCI work, the link-layer scheduling and timers run as such threads.
- **Idle (0x6f36–0x6f46, code).** When the ready list is empty the scheduler loops on `cpsie i; wfi; isb`: the CPU sleeps
  in **WFI** until an interrupt, then re-checks. (Other WFI sites: 0x5a4, 0x60e, 0x8dcc8.)
- **Timer / tick (code).** There is no SysTick; the time base is the **SP804 dual timer at 0x32a000** (its pointer and a
  RAM shadow are at 0x202008), started by 0x6f64 (control 0x3 = enable + periodic, with a reload). Thread delays and the
  scheduled radio events run off it.
- **Sleep and wake (code + measured).** Idle is WFI; deep sleep additionally powers the radio/baseband down
  (`BT_RADIO_SLEEP` 0x320050 reads asleep ~0.1 ms after a wake — measured, registers.md) and is woken through the 0x650000
  wake block and any enabled IRQ — the radio event, the SP804 timer, or the HCI doorbell from the host. The 1 s hardware
  watchdog (0x329000, measured) resets the controller if the loop stops.

## Memory map of the Bluetooth CPU (measured, registers.md)

| region | what |
|---|---|
| below ~0x100000 | ROM (the controller's mask ROM; the patch calls into it) |
| ~0x200000 | data RAM; `BT_HOOK` at 0x204164, patch blocks at 0x21e000/0x21f000 |
| 0x300000 | baseband and link-layer registers (`BT_LE_*`, `BT_BR_*` at 0x318xxx), clock/PLL (0x320xxx/0x321xxx), RNG (0x352xxx), watchdog (0x329xxx), AES (0x318354…), a PL081 DMA (0x300000), SP804 timers (0x32a000) |
| 0x370000 | packet data windows (`BT_LE_SEND/HEARD`, `BT_BR_SEND/HEARD`) |
| 0x600000 | radio: frequency (0x600104), carrier power (0x60010c), RSSI (0x410434); Wi-Fi power-up gate (0x640894) |

The clock is a PLL off a 37.4 MHz reference; the ROM runs the CPU at 48 MHz and sets a 1 s watchdog (measured).

## HCI transport over the shared bus

Host and controller do not share a UART here; HCI runs through **ring buffers in the Wi-Fi chip's RAM** (code,
`cybt_shared_bus_driver.c`; registers measured):

- Before start, the host writes the address of a packet buffer in Wi-Fi RAM to `CC_BT_BUFFER` (0x18000d68). After
  `FW_READY`, the firmware publishes a small descriptor there: a **host→controller (H2B)** buffer and a
  **controller→host (B2H)** buffer, each **0x1000 bytes (4 KB)** (`BTSDIO_FWBUF_SIZE`, code), laid out as two ring
  halves. Four 32-bit in/out indices live at fixed offsets in that area — H2B-in at +0x2000, H2B-out at +0x2004, B2H-in
  at +0x2008, B2H-out at +0x200C — and each index is a byte offset into its 4 KB ring, wrapping at the size. HCI command,
  event and ACL packets are copied into the ring and the producing side advances its "in" index.
- The **doorbell** is a toggle bit: `CC_BT_HOST_CTRL.DATA_VALID` (bit 1) flips each time the host hands over a packet; the
  firmware flips its side likewise (measured). `CC_BT_HOST_CTRL.HOST_READY` (bit 24) and `WAKE_BT` (bit 17) tell the
  controller the host is present and keep it awake; `CC_BT_CTRL.AWAKE` (bit 8) and `FW_READY` (bit 24) are the controller's
  replies.
- So from the host's view the controller is an ordinary HCI controller; the transport is just memory + a toggle, with no
  extra framing on the bus beyond SDPCM to reach the registers.

In our project the Bluetooth host stack (BTstack) runs on the **Wi-Fi CPU**, not the RP2040 (see
[addons/bluetooth](../addons/bluetooth)), so these rings are driven from inside the chip; the controller firmware is the
same either way.

### The controller side, read from the ROM (code)

The ring-and-doorbell description above is the *host's* view. Reading the ROM shows the controller's half, and it answers
the first question directly: **the transport is in the ROM, not the patch.** The controller also never touches the
chipcommon `CC_BT_*` registers (0x18000c7c / 0x18000d68 / 0x18000d6c) that the host side uses — those addresses do not
appear anywhere in the ROM, and the whole 0x18000000 space is referenced exactly once, inside an address-translation
helper at 0x7ba84 that folds Wi-Fi-side addresses into a local window (0x18000000→0x700000, 0x19000000→local). Instead the
controller works a **hardware mailbox block at 0x360000**; the bridge is what mirrors that block to the chipcommon
`CC_BT_*` registers (the mirroring itself is inferred, guess):

- **Interrupt.** IRQ15 (vector 0x348, code) is the host-communication interrupt. Its stub reads a handler pointer from
  RAM 0x201f90 and calls it; that pointer is installed by ROM routine 0x5f60, called from the transport init at 0x1a166
  with handler **0x608bc** (and cleared to 0 by early init at 0x447c). The doorbell path is therefore wholly ROM.
- **Service routine 0x608bc** reads mailbox status at [0x360000 + 0xa8], masked by [0x360000 + 0x84], acknowledges by
  clearing bit 2 of +0xa8, then drives a state machine on a control struct at RAM 0x201fd0 (its state byte at +13).
- **Transfer engine 0x606ee** is a `tbb` jump table over that state (states 0–8): a chunked copy with a data pointer at
  +16, a chunk length at +14 and a remaining count at +20 — the controller-side counterpart of advancing the ring
  in/out indices. The transport code runs roughly across ROM 0x60000–0x60a60 and touches the 0x360000 mailbox throughout.
- The **HCI and Link-Manager core** is separate, around ROM 0x40000; its init at 0x406ea is the one place the ROM logs a
  name (`BT:HCI&LM` at 0x4082c) and its state lives in data RAM at 0x206dc4–0x206f28. The transport engine hands received
  command/ACL bytes to this core and takes event/ACL bytes back from it for the return direction.

What the ROM does **not** settle: the maximum ACL payload the controller advertises, the number of HCI buffers, and the
Number-Of-Completed-Packets flow control. The copy engine counts bytes per chunk but carries no ring-size constant — the
4 KB ring size is the host side's (`BTSDIO_FWBUF_SIZE`). The constants 0xfb (251) and 27 sit near the HCI core (0x40bdc,
0x41a3e), the LE data-length limits, but I did not tie them to a specific Read-Buffer-Size response, so the advertised
caps stay **unread** (tried: scanning the HCI core for buffer-size literals; the command-response builders are not yet
located).

## Link-layer scheduling: classic and LE

The firmware programs the baseband state machine; the registers that do the work are measured in detail in
[registers.md](registers.md) (they were exercised without the vendor firmware, which is why we know them). What the
firmware adds on top is the timing and policy:

- **LE.** `BT_LE_START` (0x318014) transmits one packet and listens for the answer, or just listens; the baseband fills
  in the NESN/SN bits and retransmits until acknowledged, and answers a good packet 151 µs later by itself (measured).
  The firmware sets the access address, CRC init, channel (`BT_LE_CHANNEL`) and whitening index, schedules advertising and
  connection events against the native clock, and runs the connection state machine. One LE connection, peripheral role
  (README of `addons/bluetooth`).
- **Classic.** `BT_BR_COMMAND` (0x318000) runs inquiry/page scans and connections; the baseband hops by the piconet clock
  and LAP by itself, answers inquiries with an FHS packet, and does the role switch (measured, in great detail in
  registers.md). The firmware sets the piconet registers, the AFH map (`BT_BR_AFH_MAP`), the scan windows and the packet
  types, and drives the connection each slot. `BT_BR_DATA_PATH` selects whether the CPU or a DMA channel moves the payload
  (the firmware uses the DMA for larger packets, measured). One classic connection.
- Payload moves through the PL081 **DMA** (channel 0) between the packet windows (0x370xxx) and a buffer, set up per
  transmit/receive (measured, registers.md `BT_BR_DATA_PATH`); this keeps the CPU out of the byte path much as the Wi-Fi
  side's DMA does.

### How a connection event runs, read from the ROM (code)

The measured picture above — the firmware arms the baseband, the hardware runs the air exchange by itself — is confirmed
by the ROM, and the ROM fills in *how the firmware learns the event is done*: it is **interrupt-driven off a
baseband event-status block at 0x314000**, not polled.

- The baseband and radio raise IRQ0–14, whose stubs all funnel into one group handler at **0x16cce** (code). That handler
  reads the pending-event word at [0x314000 + 4], and for each set bit dispatches a handler and then **acknowledges by
  writing the bit back** to [0x314000 + 4]. Bit 2 leads to an event-completion handler at **0x1b860**; a group of bits
  (mask 0x78) leads to another. So one connection event is: the ROM programs the command block at 0x318000 for the slot,
  the hardware does the TX/RX/ack/hop autonomously, and on completion it sets a bit at 0x314000+4 → IRQ → 0x16cce →
  0x1b860, which reads the result and advances the connection state. The 0x318000 block is written from ~139 sites in the
  ROM — the scheduler is spread across it, not one routine.
- **Radio setup** is the 0x600000 register block (code): the ROM loads base 0x600000 and writes frequency at +0x104 and
  carrier power at +0x10c (and the RSSI read-back), from many sites across ROM 0x18xx–0x28xx. This matches the measured
  `BT_RADIO_*` map; the ROM confirms the firmware, not the hardware, picks the per-event frequency.
- **Number of connections, channel selection and retransmission** I did not newly pin from the ROM beyond the measured
  behaviour (one LE + one classic per the `addons/bluetooth` README; baseband-driven hopping and auto-ack). I did not find
  a connection-context array sized to a fixed count, so the "one each" limit stays the README's claim, not a ROM reading.

## Encryption

- The controller has a **hardware AES-128 block** at 0x318354…0x318c40 (`BT_AES_*`), reachable after waking the radio
  block (`BT_RADIO_WAKE` 0x320028 = 0x200). It encrypts one block in about 13 µs — no faster than table-based software AES
  (measured). The firmware uses it for the link-layer key stream and for Secure Connections crypto.
- Random numbers come from a hardware RNG at 0x352600 (`BT_RNG_*`, measured), surfaced to the host as HCI LE Rand; our
  `addons/bluetooth` uses this for pairing (README).
- Pairing itself (LE Secure Connections, classic Secure Simple Pairing) is mostly host-stack work; the controller provides
  the AES, the RNG and the air encryption.
- From the ROM (code): the AES block is reached as the 0x318000 baseband window at offset 0x354 and up — the same base
  the link layer uses, not a separate peripheral — so the key is loaded into those registers and a block is run inline
  with the slot. **The per-packet counter — the LE nonce / packetCounter and the classic encryption clock — I did not
  isolate in the ROM** (tried: following the AES-register writers back to their callers; they fan out through the
  link-layer code and I could not separate the counter-increment path from the rest with confidence). So "key + counter"
  is answered only to the level of *where the AES runs*, not *how the counter is maintained*.

## Sleep

`CC_BT_CTRL.AWAKE` (bit 8) and the `WAKE_BT` bit let the controller sleep when idle and the host keep it awake when needed
(measured). The radio block sleeps separately: `BT_RADIO_SLEEP` (0x320050) reads asleep about 0.1 ms after a wake, and
while asleep the baseband registers read back invalid (measured). So the controller powers the radio down between
scheduled events, like the Wi-Fi side between beacons.

## Coexistence with Wi-Fi

The two radios share one antenna; arbitration is split between the two firmwares and the hardware:

- On the **Wi-Fi** side the coexistence module (`btc_*`, `phy_btc_restage_rxgain`, `bt_regs_read`, `mws_coex_bitmap`) reads
  the Bluetooth core's state and steps Wi-Fi's receive gain and acknowledgement behaviour down while Bluetooth has the
  antenna (see [vendor-firmware-wifi.md](vendor-firmware-wifi.md)).
- The **antenna switch** is the Wi-Fi MAC's `MAC_ANT_A` / `MAC_ANT_B` (measured); connecting it to Wi-Fi vs. leaving it to
  Bluetooth is a register write, and getting it wrong costs ~23 dB (measured, registers.md).
- The Bluetooth controller limits its own activity (AFH to avoid busy channels, scheduled events) so the two can
  interleave. The exact grant/priority signalling between the cores is **unknown** from this reading.

### Who signals whom, read from the ROM (code + guess)

This is the answer we most wanted, so it is worth being exact about what the ROM does and does not show. The Bluetooth
CPU's side has **two** channels to the rest of the chip, and they are different things:

- The **HCI channel** is the 0x360000 mailbox (point 3). It carries commands/events/data and a wake handshake. It is *not*
  the coexistence channel — losing the antenna is not an HCI event.
- For **antenna coexistence**, the Bluetooth ROM writes **no explicit grant-request register** that we could find. The
  0x640000/0x650000 blocks the ROM does touch are radio/PMU power sequencing (e.g. 0x2ef8), not a coex handshake, and the
  ROM has no coex/MWS/grant strings. The most consistent reading (guess) is that the Bluetooth **baseband exposes its
  activity to the Wi-Fi PHY in hardware** — the Wi-Fi side's `bt_regs_read` / `mws_coex_bitmap` *reads* the Bluetooth
  core's state rather than being handed a grant — so **the decision lives on the Wi-Fi side**, not in the Bluetooth
  firmware. The Bluetooth firmware's only contribution is to keep its own air time bounded (AFH, scheduled events).

So for **our own Wi-Fi firmware** to let the vendor Bluetooth firmware run beside it, it must, in order:

1. **Power and clock the Bluetooth core.** Set `BT_WLAN_PWRUP` (0x640894 = 3) and keep the shared PLL/37.4 MHz reference
   up; without it the reset vector at 0x1dc never runs. Then leave the Bluetooth-owned PMU/PLL/baseband regions alone.
2. **Be the HCI host.** Allocate the H2B/B2H rings in Wi-Fi RAM, publish their descriptor at `CC_BT_BUFFER` (0x18000d68),
   raise `FW_READY`/`HOST_READY`/`WAKE_BT`, and service the `DATA_VALID` doorbell in both directions. The controller side
   of this is wholly in ROM (the 0x360000 mailbox + IRQ15), so we only have to match the protocol — which is exactly what
   the vendor adds as the `btsdio` module in `wb.raw`.
3. **Honour the wake handshake** (`AWAKE`/`WAKE_BT`) so the controller may sleep between events without dropping packets.
4. **Arbitrate the antenna.** Because the decision is ours, our Wi-Fi firmware must read the Bluetooth core's activity and
   (a) hand the antenna switch (`MAC_ANT_A`/`MAC_ANT_B`) to Bluetooth during its events and (b) step Wi-Fi RX gain/ack down
   while Bluetooth is active — the `btc` arbiter. Skip this and the two radios fight over the one antenna (~23 dB loss,
   measured). This is the part our bare stack does **not** have yet.

The gap for a full implementation is the arbiter's algorithm and the exact Bluetooth-activity lines the Wi-Fi PHY samples;
those live in the Wi-Fi side's `btc` code in `wb.raw`, which is not disassembled, not in the Bluetooth ROM.

For our use: running Bluetooth next to TCP/IP means loading the combined image `wb.raw` on the Wi-Fi CPU and the
controller patch on the Bluetooth CPU. What `wb.raw` (7.95.61) actually adds over the Wi-Fi-only `w.raw` (7.95.49) is the
**`btsdio` transport** — the HCI-over-shared-bus glue above — which is its only extra module in the build banner and
accounts for the ~6.9 KB-larger image (corrected: the first round called this extra "coexistence glue"). The coexistence
code itself is **not** `wb.raw`-specific: `btcx` is in *both* banners, and the coex routines (`bt_regs_read`,
`phy_btc_restage_rxgain`) live in the shared ROM, so even the Wi-Fi-only firmware arbitrates with an active Bluetooth
core. Our bare stack has no coexistence at all — only one radio can use the antenna
([net-without-firmware.md](net-without-firmware.md)).

## What our own controller could reuse from the ROM

The Wi-Fi ROM gives us [regs/rom.csv](../regs/rom.csv) — functions our firmware *calls*, because our firmware runs on that
same Wi-Fi CPU. **The Bluetooth ROM is not like that.** It runs on a second CPU we do not execute on (our code is on the
Wi-Fi CPU and the RP2040), so there is no `CYW_ROM(...)`-style call into it. These functions would only matter if we wrote
our *own* firmware to run on the Bluetooth CPU in place of the vendor patch — and for that, the reusable value of the ROM
is mostly the **register sequences already captured in [registers.md](registers.md)** (radio, AES, RNG, baseband), not
callable code: the callable code is this ROM's RTOS plumbing, bound to its own RAM layout, so it is documentation of the
CPU, not a drop-in library.

With that caveat, the functions I read to the end (code). Addresses are Bluetooth-CPU ROM addresses:

| addr | name | args | what it does |
|---|---|---|---|
| 0x7ba84 | `ADDR_XLATE` | (addr) → addr | folds an address into the CPU's local window: 0x19000000→local/ROM, 0x00180000→0x600000, 0x18000000→0x700000, 0x00200000→0x740000, others→0x680000/0x780000. This *is* the Bluetooth CPU's window map. |
| 0x6e54 | `ISR_ENTER` | () | increments the IRQ-nesting counter at RAM 0x201fdc and saves r10; every IRQ stub calls it first. |
| 0x6e10 | `ISR_EXIT` | () | decrements that counter and, if a reschedule is due, sets PendSV (ICSR at 0xe000ed04 = 0x10000000); every IRQ stub tail-calls it. |
| 0x5f60 | `HOSTIRQ_REGISTER` | (id, fn) | installs `fn` as the IRQ15 host-communication callback (RAM 0x201f90) and stores `id` to the 0x360000 mailbox +0x14 (via 0x60e0). |
| 0x606ee | `TRANSPORT_STEP` | (ctx) | runs the mailbox transfer state machine (a `tbb` over ctx state@+13; data ptr@+16, chunk len@+14, remaining@+20). |

All are marked **code** — read from the disassembly, not exercised (the boards were not used this round). They are listed
here, not in `regs/`, because `regs/` is the host-accessed chip map and these are internal to the other CPU.

## What is unknown (Bluetooth)

- **What each patched ROM function fixes.** The ROM is now in hand and the patch mechanism is read out (the config patch
  table and its 14 slots, above); the slots' tail-call targets are named ROM addresses, but *why* each one is replaced —
  the behaviour it corrects — is not recoverable without the errata, and the ROM has almost no log strings to go by.
- The grant/priority handshake between the Bluetooth and Wi-Fi cores for the antenna (the controller side is the 0x360000
  mailbox and the coex registers; the Wi-Fi-side `btc` arbiter in `wb.raw` is not disassembled).
- The maximum HCI ACL payload, the HCI buffer count, and the completed-packets flow control the controller advertises.
  The ring is 4 KB per direction (host side); the controller's copy engine carries no such cap, and the Read-Buffer-Size
  response builder was not located in the HCI core.
