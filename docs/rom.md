# What the ROM of the Wi-Fi CPU has for us

The CYW43439 has 640 KB of mask ROM at 0x800000, made for the vendor firmware. Code that we call there does not take
room in the 505 KB of RAM that our program shares with its packets. This is the result of a sweep of that ROM for
general-purpose functions: what is there, what was checked, what our firmware uses and what it cannot use.

The functions are in [regs/rom.csv](../regs/rom.csv) ([registers.md](registers.md#rom-functions) shows it) and are
called with `CYW_ROM(ROM_NAME, ...)`. The ROM itself is the vendor's and is not in this repository: here are addresses,
arguments and what was measured.

## How a function gets into the list

1. **Found** by what it does: every function of the ROM (about 3400) was called in an emulator with the arguments of
   `memcpy()`, `strlen()`, a division and so on, and the constants of hashes, ciphers and checksums were searched in the
   data.
2. **Clean:** it and everything it calls is code of the ROM alone. The vendor firmware replaces 82 functions of the ROM
   with code in RAM (a patch table of the RAM core), and the ROM calls 167 functions through a jump table at 0x100 to
   0x398 that only the vendor firmware fills. A function that is replaced, or reaches a replaced one or the jump table,
   is not in the list. Neither is one that keeps state in the RAM of the vendor firmware (its heap, its timers).
3. **Checked** by `tests/rom.py`: in an emulator on the PC against the test vectors of the standard and against Python,
   with random input at every alignment and length. The test reads the addresses from `regs/rom.csv`, so it tests the
   table. It needs a dump of the ROM, which `tools/rom_dump.py read PORT report.json --dump FILE` reads from a board.

The cycles below are calculated from the instruction timings of the Cortex-M3 and are no measurement on a chip.

## Usable

| what | functions | notes |
|---|---|---|
| C library | `MEMCMP`, `MEMCPY`, `MEMMOVE`, `MEMSET`, `STRCMP`, `STRLEN`, `STRNCMP`, `STRNCPY`, `STRRCHR` | as in C. `MEMCMP`, `STRCMP`, `STRLEN` go byte by byte: 12, 13 and 7 cycles per byte, about twice what the C library of the compiler takes |
| copying | `MEMCPY`, `MEMMOVE` | 0.73 cycles per byte when both addresses are off a multiple of 4 by the same amount (it copies up to the boundary first), 9.0 when they are not |
| checksums | `CRC32` | the one of Ethernet and Wi-Fi, 13 cycles per byte |
| hashes | `MD5_*`, `SHA1_*`, `SHA256_*`, `SHA256_BLOCKS` | |
| keyed hashes | `HMAC_SHA1`, `HMAC_SHA256` | `HMAC_SHA256` gives a wrong result with a key of more than 64 bytes: it then hashes what was on its stack |
| keys of Wi-Fi | `PRF_SHA1` (WPA2), `KDF_SHA256` (WPA3, 802.11w) | keys of at most 64 bytes; label and data together at most 120 bytes, because both keep them on their stack |
| password to key | `PASSHASH_START`, `PASSHASH_STEP`, `PASSHASH_GET` | PBKDF2 of WPA2 in slices. 24000 cycles per round, 2.0 s for a key. `firmware/wifi/wpa_key.c` takes 6600 per round with a SHA-1 of its own (340 bytes), so it stays |
| AES | `AES_KEY_ENCRYPT`, `AES_KEY_DECRYPT`, `AES_ENCRYPT`, `AES_DECRYPT` | 1130 cycles per block with 128 bits. Table lookups, which is no leak on a CPU without a cache |
| AES modes | `AES_WRAP`, `AES_UNWRAP` (RFC 3394), `AES_CMAC` (RFC 4493) | wrap and unwrap take 670 bytes of stack. `AES_CMAC` takes the data in one piece |

All of them need `[0x3c0] = 0x08070a` for AES, which `start.c` writes, and nothing else in RAM.

## Not usable, and why

| what | where | why not |
|---|---|---|
| formatting (`vsnprintf`, `snprintf`, `sprintf`) | 0x807348, 0x807178, 0x807190 | not the `printf()` of C: numbers with a width are always filled with zeros (`%5d` gives `00042`), text is always left-justified, no `%lld`, `%zu`, `%*d`, `%+d`, no precision. `firmware/base/printf.c` (about 900 bytes without floating point) stays |
| the `printf` of the ROM | 0x8070f8 | writes through the jump table of the vendor firmware (0x304, 0x308) |
| big numbers and elliptic curves (P-256, P-384) | 0x800da8 to 0x806fff | the vendor's WPA3. It takes its memory from the caller, which would be fine, but modular addition and subtraction branch on a carry that depends on the secret. The vendor firmware replaces just these (0x801bd4, 0x802830) with versions that calculate both results and choose without a branch, and three more (0x8022b4, 0x802378, 0x8027c4). What is left for the ROM's code is arithmetic on public numbers, and micro-ecc (11.8 KB in RAM) is needed for the secret ones anyway |
| AES-CCM | 0x800040, 0x8000e8, 0x800184 | the interface is a whole 802.11 frame with its header; `firmware/radio/mac_ccm.h` (460 bytes) works on the parts of a frame where they are. Not checked |
| internet checksum | 0x807c2c, 0x807c5c | 16 bits per step, 4.0 cycles per byte; `tip_sum()` takes 1.6 |
| numbers from text (`strtoul`, `atoi`) | 0x80791c, 0x807558 | found, but nothing in our firmware needs them. Not in the list |
| parts of a management frame (find an element by its number) | 0x8078a0 | 42 bytes; ours is inline and as small. Not in the list |
| SHA-384 and SHA-512 | | not in the ROM (their constants are nowhere in it) |
| inflate, LZMA | | not in the ROM |
| random numbers | | no generator found: none of the usual constants is in the ROM |
| division of 64 bits, sorting | | not found |
| the heap, and what allocates: timers, lists, packets | 0x80b6bc, 0x80b7cc, 0x80bb28 | its state is in RAM at 0x3a0 to 0x478, which from 0x400 on is our program |
| TKIP | | its table is not in the ROM |

## The check of the ROM

`cyw_rom_ok()` compares a hash of the ROM with the one that this library was made for, and `cyw_radio_start()` fails
with `CYW_E_ROM` on another ROM. Two Pico W had the same ROM (chip revision 5). See [Memory](own-firmware.md#memory) in
the design for what our firmware calls today.
