# Packing the Wi-Fi firmware smaller: ideas and measurements

`CYW_FIRMWARE_COMPRESSED` packs with LZMA after a filter for code: targets of calls become absolute, and loads from the literal pool get the distance from the next unused literal (`filter_code()` in `tools/pack.py`). This page lists ideas for a better ratio. The packer may take any time and knows the one file it packs; the unpacker has to stay small (2 KB now), fit in the chip's RAM next to the firmware, and not delay the start much. Apart from that filter, nothing here is built in yet.

All sizes are bytes for the vendor firmware 7.95.49 without Bluetooth (224,190 bytes), measured on a PC, without the unpacker. Every transform was checked by undoing it. "Idea" means that nothing was measured.

## Results

| method | size | against the filter for calls |
|---|---:|---:|
| LZMA without a filter | 121,078 | +5,428 |
| LZMA with the filter for calls, the first version | 115,650 | |
| the same, literals not taken for calls | 115,515 | −135 |
| **and `LDR` from the literal pool predicted: now** | **114,484** | **−1,166** |
| and literal pools packed apart | 114,322 | −1,328 |
| and the two bytes of each halfword swapped | 117,025 | +1,375 |
| `zpaq -m5` after the filters for calls and `LDR` | 109,703 | −5,947 |
| `paq8px -8` after the filter for calls | 92,528 | −23,122 |
| `paq8px -8` after the filters for calls and `LDR` | 91,659 | −23,991 |

`lc`, `lp` and `pb` of LZMA were chosen anew for each row with `lc + lp` up to 4; 1, 1, 1 stays the best or within 0.02 % of it for the first five rows. The row "now" uses 1, 1, 1; the best setting gives 114,473.

`paq8px` shows that about 24 KB more redundancy can be found, but it needs 2.4 GB of RAM and 46 s on a PC. It is a mark to compare with, not a candidate.

### A predictor that knows the instructions

A prototype mixed up to 20 predictions for each bit: previous halfwords, previous opcodes without their registers, registers written last, last memory access, last `PUSH`, last call, and a match model. Its contexts and rates were tuned only roughly.

| memory for its tables | size | against the filter for calls |
|---|---:|---:|
| 64 MB, 20 contexts | 110,970 | −4,680 |
| 128 KB, 8 contexts | 123,542 | +7,892 |
| 128 KB, 5 contexts | 123,643 | +7,993 |

So in this form it is **worse than LZMA with the memory that the chip has**. The limit is memory, not only time: the firmware is 1.8 million bits, and each context needs its own counters. Its speed on the chip was not measured.

## Built in: loads from the literal pool

Compilers use the slots of a literal pool mostly in order, so the filter stores the distance from the next unused slot instead of the offset of `LDR Rt, [pc, #n]`. Both directions follow the same rule while walking through the code, so no side data is needed. The walk also knows which words are literals and leaves them alone.

The firmware gets 1,166 bytes smaller and the unpacker 218 bytes larger, so 948 bytes of flash are saved. In an emulator the unpacker runs 1.6 % more code. Not measured on a board.

Packing the pools apart would save only 150 bytes more. Not worth the second stream.

## Built in: the Pico unpacks what the chip cannot

To unpack itself, a program needs room for the packed and the unpacked image in its own memory. A large one with few variables has none and used to be stored as it is. Now `tools/chip_build.py` packs it for the Pico (`host/cyw_unpack.c`), which unpacks it in parts of 256 bytes while it loads. It can copy only from the last 4 KB, which costs little:

| copies from the last | Wi-Fi firmware | program of `modules/net` with nearly all options, 163,128 bytes |
|---|---:|---:|
| 4 KB | 118,851 | 107,450 |
| 8 KB | 117,394 | 106,447 |
| 16 KB | 116,291 | 105,738 |
| any distance | 114,484 | 104,604 |

The list of moved words is not packed then, because it is needed from the first part on. It is stored as steps of one byte. The code on the Pico takes 2.8 KB of flash, only if a program needs it. This saves flash, not memory in the chip: the program still has to fit there.

`cyw_run()` on a Pico W at 125 MHz, in ms, at least 6 starts each:

| program | bytes | packed | plain | the chip unpacks it | the Pico unpacks it |
|---|---:|---:|---:|---:|---:|
| `modules/net` with TLS, HTTP and MQTT, smallest buffers | 96,568 | 63,836 | 85 | 358 (buffers 6 KB larger) | 603 |
| `tests/firmware/large.c`, just below and just above the limit | 87,496 | 57,088 and 55,244 | 67 | 361 | 599 |
| 334 KB without the Wi-Fi firmware (`cyw_host`) | 333,672 | 227,532 | 114 | no room | 2378 |

It needs 13,012 bytes of heap in one piece. `tests/firmware.py` tests both sides of the limit, damage and too little heap.

## Ideas not measured

- **The ROM of the chip as a dictionary, read by the packer from the board.** The unpacker can copy from the ROM, which costs no flash, and firmware in RAM often contains changed copies of ROM functions. The ROM may differ between revisions of the chip, so the packer reads it from the very board it packs for, through `examples/monitor`. Such an image fits only chips with the same ROM: the unpacker has to compare a CRC of the parts it uses before it starts, and the option has to stay off by default. The revision (`CC_CHIP_ID`, bits 19:16) helps to explain a failure, but does not prove that the ROM is the same. Only for the Wi-Fi firmware, not for programs next to it, because the running firmware patches the ROM. The ROM itself must not be published. `python tools/rom_gain.py PORT` measures what it would save, `tools/rom_dump.py` compares boards. Measured on a Pico W: 98,886 bytes with the ROM as it is, 15,598 less than now, and 95,148 with the code in the ROM filtered too, 19,336 less; both without the larger unpacker. Learning the probabilities from the ROM would add only about 250. Two Pico W had the same ROM (revision 5); a Pico 2 W was not compared.
- **A better search in the packer.** Same format and same unpacker: choose matches by their real cost with the adapted probabilities, repeated until nothing improves. Costs nothing on the chip. Probably about 1 %.
- **Starting probabilities and rates fitted to the file.** LZMA starts every probability at one half. Stored starts cost bytes themselves, so only a few are worth it. The mean of a fast and a slow counter also predicts better, for more time and twice the work area.
- **LZMA with better contexts for its literals.** Keeps the matches of LZMA, which need no counters, and its small tables. Instead of the top bit of the previous byte use the kind of the instruction and which half of it comes next. The most promising way to use knowledge of the instructions within the memory of the chip.
- **Calls as an index** into a table of the functions, or as "one of the last targets".
- **Different settings for different parts.** By a rough count about 80 % of the firmware is code, the rest tables, text and zeros. The packer can try all settings for each block.
- **A neural predictor** is unlikely to pay: its weights would have to be stored too.

## What did not work

- **Swapping the bytes of a halfword**, so that the opcode comes before its operands: 2.7 KB worse with every setting tried.
- **Hashed contexts in 128 KB**, see above. More contexts make it worse, because they push each other out.

## To keep in mind

- The unpacker now takes about 23 CPU cycles per bit that comes out (0.43 s at 96 MHz). Mixing several predictions would take several times as long.
- The host waits for a packed program as long as 1000 CPU cycles for each byte take (`unpack()` in `host/cyw_host.c`). By counting instructions in an emulator, 260 KB of which 200 KB cannot be packed need about 280 for each. A much slower unpacker needs a longer limit.
