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
read by pico-sdk's `cybt_fw_download`, which the project mirrors in `tools/bt_loader.py` / `chip/bt_loader.S`). Parsing the
whole file (private tool `bt_parse.py`) gives **30 write records, 6 746 bytes**, into five ranges of the Bluetooth CPU's
address space (code; host/Wi-Fi add 0x19000000):

| range (BT CPU) | size | what it is |
|---|---:|---|
| 0x0d0200–0x0d0f90 | 3 472 B | a block of patch code/data low in the map |
| 0x21e000–0x21e042 | 66 B | a small table |
| 0x21f000–0x21fc80 | 3 200 B | the main block of patch code/data in RAM |
| 0x2038d4 | 4 B | a pointer, set to 0x21e000 (the table above) |
| 0x204164 | 4 B | `BT_HOOK`, set to 0x0005f7ed (a ROM entry, odd = Thumb) |

The sequence the driver follows (code, `cybt_shared_bus_driver.c`):

1. Power up the path into Wi-Fi RAM and the Bluetooth core (`BT_WLAN_PWRUP` 0x640894 = 3, measured).
2. Write all the records into Bluetooth memory over the bus.
3. `BT_HOOK` (0x204164) is the last meaningful write. The Bluetooth **ROM idle loop calls the function at `BT_HOOK` if it
   is non-zero** (measured, [registers.md](registers.md)); the firmware points it at a ROM entry (0x5f7ec) that, with the
   pointer at 0x2038d4 → the table at 0x21e000, applies the patch and brings the controller up. So the patch does not
   overwrite the ROM's reset vector; it hooks the existing idle loop, the same trick our own Bluetooth programs use.
4. The host then waits for `CC_BT_CTRL.FW_READY` (bit 24), which the firmware sets about **0.29 s** after start
   (measured). `CC_BT_CTRL.AWAKE` (bit 8) tells whether the controller is awake.

**What it changes, as far as visible.** The patch was not disassembled instruction by instruction (no Bluetooth
disassembler was set up here, and its code is not reproduced). A scan of the two code blocks (private `bt_parse.py`) shows
they reference ROM routines below 0x100000 (about 220 word-sized references), Bluetooth RAM at 0x20xxxx, the baseband and
clock/AES/timer registers at 0x3xxxxx (about 30), and the radio block at 0x6xxxxx (about 40). In other words the patch is
real controller glue that calls into the ROM and drives the radio, baseband, clock and timers — not just a data blob. It
also carries two config blocks (the `BRCMcfgS`/`BRCMcfgD` markers are visible in the data): the standard Broadcom
"config download" that sets things such as the crystal frequency (37 MHz, from the version string) and buffer addresses.
The exact instruction-level changes and which ROM bugs they fix are **unknown** from this reading.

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
  `FW_READY`, the firmware publishes a small descriptor there: a **host→controller** buffer and a **controller→host**
  buffer, each with separate in/out indices (offsets 0x2000–0x200C in that area). HCI command, event and ACL packets are
  copied into the ring and the index advanced.
- The **doorbell** is a toggle bit: `CC_BT_HOST_CTRL.DATA_VALID` (bit 1) flips each time the host writes or reads a
  packet; the firmware flips its side likewise (measured). `CC_BT_HOST_CTRL.HOST_READY` (bit 24) and `WAKE_BT` (bit 17)
  tell the controller the host is present and keep it awake.
- So from the host's view the controller is an ordinary HCI controller; the transport is just memory + a toggle, with no
  extra framing on the bus beyond SDPCM to reach the registers.

In our project the Bluetooth host stack (BTstack) runs on the **Wi-Fi CPU**, not the RP2040 (see
[modules/bluetooth](../modules/bluetooth)), so these rings are driven from inside the chip; the controller firmware is the
same either way.

## Link-layer scheduling: classic and LE

The firmware programs the baseband state machine; the registers that do the work are measured in detail in
[registers.md](registers.md) (they were exercised without the vendor firmware, which is why we know them). What the
firmware adds on top is the timing and policy:

- **LE.** `BT_LE_START` (0x318014) transmits one packet and listens for the answer, or just listens; the baseband fills
  in the NESN/SN bits and retransmits until acknowledged, and answers a good packet 151 µs later by itself (measured).
  The firmware sets the access address, CRC init, channel (`BT_LE_CHANNEL`) and whitening index, schedules advertising and
  connection events against the native clock, and runs the connection state machine. One LE connection, peripheral role
  (README of `modules/bluetooth`).
- **Classic.** `BT_BR_COMMAND` (0x318000) runs inquiry/page scans and connections; the baseband hops by the piconet clock
  and LAP by itself, answers inquiries with an FHS packet, and does the role switch (measured, in great detail in
  registers.md). The firmware sets the piconet registers, the AFH map (`BT_BR_AFH_MAP`), the scan windows and the packet
  types, and drives the connection each slot. `BT_BR_DATA_PATH` selects whether the CPU or a DMA channel moves the payload
  (the firmware uses the DMA for larger packets, measured). One classic connection.
- Payload moves through the PL081 **DMA** (channel 0) between the packet windows (0x370xxx) and a buffer, set up per
  transmit/receive (measured, registers.md `BT_BR_DATA_PATH`); this keeps the CPU out of the byte path much as the Wi-Fi
  side's DMA does.

## Encryption

- The controller has a **hardware AES-128 block** at 0x318354…0x318c40 (`BT_AES_*`), reachable after waking the radio
  block (`BT_RADIO_WAKE` 0x320028 = 0x200). It encrypts one block in about 13 µs — no faster than table-based software AES
  (measured). The firmware uses it for the link-layer key stream and for Secure Connections crypto.
- Random numbers come from a hardware RNG at 0x352600 (`BT_RNG_*`, measured), surfaced to the host as HCI LE Rand; our
  `modules/bluetooth` uses this for pairing (README).
- Pairing itself (LE Secure Connections, classic Secure Simple Pairing) is mostly host-stack work; the controller provides
  the AES, the RNG and the air encryption.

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

For our use: the combined Wi-Fi image `wb.raw` carries the extra coexistence glue (its `text` is ~6.6 KB larger than the
Wi-Fi-only `w.raw`), so running Bluetooth next to TCP/IP means loading `wb.raw` on the Wi-Fi CPU and the controller patch
on the Bluetooth CPU. Our bare stack has no coexistence at all — only one radio can use the antenna
([net-without-firmware.md](net-without-firmware.md)).

## What is unknown (Bluetooth)

- The instruction-level content of the patch and which ROM behaviour it changes (structure and register classes only,
  above; no Bluetooth disassembler was available and the code is not reproduced).
- The exact layout the firmware publishes for the HCI rings beyond the in/out index offsets, and the maximum packet size.
- The grant/priority handshake between the Bluetooth and Wi-Fi cores for the antenna.
- Most of the Bluetooth ROM that the `BT_HOOK` entry (0x5f7ec) calls into.
