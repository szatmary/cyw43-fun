# Packing the Wi-Fi firmware smaller: ideas and measurements

`CYW_FIRMWARE_COMPRESSED` packs with LZMA after making the targets of calls absolute. This page lists ideas for a better ratio. The packer may take any time and knows the one file it packs; the unpacker has to stay small (2 KB now), fit in the chip's RAM next to the firmware, and not delay the start much. Nothing here is built in yet.

All sizes are bytes for the vendor firmware 7.95.49 without Bluetooth (224,190 bytes), measured on a PC, without the unpacker. Every transform was checked by undoing it. "Idea" means that nothing was measured.

## Results

| method | size | against now |
|---|---:|---:|
| LZMA without a filter | 121,078 | +5,428 |
| **LZMA with the filter for calls: now** | **115,650** | |
| the same, literals not taken for calls | 115,515 | −135 |
| and `LDR` from the literal pool predicted | 114,473 | −1,177 |
| and literal pools packed apart | 114,322 | −1,328 |
| and the two bytes of each halfword swapped | 117,025 | +1,375 |
| `zpaq -m5` after the filters for calls and `LDR` | 109,703 | −5,947 |
| `paq8px -8` after the filter for calls | 92,528 | −23,122 |
| `paq8px -8` after the filters for calls and `LDR` | 91,659 | −23,991 |

`lc`, `lp` and `pb` of LZMA were chosen anew for each row with `lc + lp` up to 4; 1, 1, 1 stays the best or within 0.02 % of it for the first five rows.

`paq8px` shows that about 24 KB more redundancy can be found, but it needs 2.4 GB of RAM and 46 s on a PC. It is a mark to compare with, not a candidate.

### A predictor that knows the instructions

A prototype mixed up to 20 predictions for each bit: previous halfwords, previous opcodes without their registers, registers written last, last memory access, last `PUSH`, last call, and a match model. Its contexts and rates were tuned only roughly.

| memory for its tables | size | against now |
|---|---:|---:|
| 64 MB, 20 contexts | 110,970 | −4,680 |
| 128 KB, 8 contexts | 123,542 | +7,892 |
| 128 KB, 5 contexts | 123,643 | +7,993 |

So in this form it is **worse than LZMA with the memory that the chip has**. The limit is memory, not only time: the firmware is 1.8 million bits, and each context needs its own counters. Its speed on the chip was not measured.

## Worth doing first

1. **Predict `LDR Rt, [pc, #imm]`.** Compilers use the slots of a literal pool mostly in order, so the filter stores the distance from the next unused slot instead of the offset. Both directions follow the same rule while walking through the code, so no side data is needed. The walk also knows which words are literals and keeps the filter for calls away from them. 1.2 KB less, for a few more lines in `restore_calls()` and almost no time.

Packing the pools apart saves only 150 bytes more. Not worth the second stream.

## Ideas not measured

- **The ROM of the chip as a dictionary.** It can be read by the unpacker and costs no flash. Firmware in RAM often contains changed copies of ROM functions, so matches into the ROM could save much. It could also train the predictor before the first byte. Needed: a dump of the ROM at build time, which must not be published, a check of the ROM before unpacking (`cyw_radio_start()` already compares a fingerprint), and the filter for calls applied to what is copied. The first step is cheap: dump the ROM, filter it and pack the firmware with it as the preset dictionary on a PC.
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
- The host waits at most 1 s for a packed program (`unpack()` in `host/cyw_host.c`). By counting instructions in an emulator, 260 KB of which 200 KB cannot be packed take about 0.75 s at 96 MHz and 1.2 s at 60 MHz. The second would be reported as `CYW_E_DAMAGED` although nothing is damaged. Any slower unpacker needs a longer limit, best one that depends on the clock.
