# Packing the Wi-Fi firmware smaller: ideas and measurements

`CYW_FIRMWARE_COMPRESSED` packs with LZMA after a filter for code: targets of calls and long branches become absolute, and loads from the literal pool get the distance from the next unused literal (`filter_code()` in `tools/pack.py`). The contexts of LZMA are the kind of a byte in Thumb code (`tools/thumb_lzma.py`). This page lists ideas for a better ratio. The packer may take any time and knows the one file it packs; the unpacker has to stay small (2 KB now), fit in the chip's RAM next to the firmware, and not delay the start much. What is built in has "Built in" in its heading; the rest was only measured.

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

## A compression made for this purpose: measured, not built in

The matches stay as in LZMA, but are counted in halfwords. Everything that is not copied is coded as a halfword, from its top bit down, and the model knows if it starts an instruction of 16 or 32 bits, is the second half of one, or a literal. Opcode first, then each field of its operands. Each bit gets 2 to 4 predictions, which are added up with fixed weights. The weights were trained on the Wi-Fi firmware and a program with the sockets together, belong to the unpacker, and were then used for all other images too.

| | now: LZMA | LZMA with kinds | 2 contexts | 3 contexts | 4 contexts and 2 last halfwords |
|---|---:|---:|---:|---:|---:|
| Wi-Fi firmware, 224,190 | 114,484 | 113,003 | 112,667 | 111,704 | 108,110 |
| the one with Bluetooth, 231,077 | 118,766 | 117,241 | 116,840 | 115,850 | 112,243 |
| network stack, only sockets, 38,416 | 26,252 | 25,878 | 23,842 | 23,616 | 23,082 |
| with TLS, HTTP and MQTT, 96,264 | 62,234 | 61,404 | 57,792 | 57,260 | 55,703 |
| with HomeKit too, 147,724 | 93,989 | 92,556 | 87,668 | 86,811 | 84,291 |
| with Bluetooth LE, 84,800 | 54,289 | 53,447 | 49,857 | 49,370 | 47,912 |
| `ieee802154`, 52,056 | 28,285 | 27,745 | 25,725 | 25,431 | 24,716 |
| `elrs`, 25,752 | 16,371 | 16,058 | 14,821 | 14,673 | 14,347 |
| `picopad`, 22,688 | 13,131 | 12,832 | 11,801 | 11,656 | 11,353 |
| `motion`, 18,088 | 11,182 | 10,921 | 10,198 | 10,069 | 9,796 |
| unpacker | 1,780 | about 1,900 | about 3,150 | about 3,300 | about 3,600 |
| RAM for its work | 8 KB | 8 KB | 135 KB | 136 KB | 150 KB |
| million instructions, firmware and TLS program | 33.6 + 17.6 | as now | 76.6 + 41.0 | 95.9 + 52.4 | 299 for the firmware |

The three columns on the right come from real unpackers. In an emulator they gave back every byte of the firmware, and with 2 and 3 contexts of the TLS program too; the other sizes come from the same code on a PC. 150 KB fit between the unpacked and the packed firmware, with Bluetooth 8 KB are left. Programs have that much room only if their variables are large enough; with smaller tables they get larger. "LZMA with kinds" only counts bits. It takes the literal contexts of LZMA from the kind of the halfword instead of the address. "About": these unpackers still lack the filter and the CRC, 450 bytes are added for them.

Time on a Pico W, without the filter and the CRC (only the TLS program with LZMA has them in it), counted in cycles of the chip at 96 MHz:

| | Wi-Fi firmware | TLS program | both |
|---|---:|---:|---:|
| LZMA | 0.43 s | 0.25 s | 0.69 s |
| 2 contexts, packed for fewer bits to decode: 113,515 and 58,491 bytes | 1.07 s | 0.57 s | 1.64 s |
| 3 contexts, the same: 112,802 and 58,081 bytes | 1.30 s | 0.70 s | 2.00 s |

The sizes in the table above need 6 to 9 % more instructions. The variant with 4 contexts was only run in the emulator; by its instructions the firmware alone takes about 4 s.

**Not worth it now.** The start should take about 1 s at most, with the firmware and a program with the sockets together. None of these keeps to that, and the larger unpacker eats most of the gain for the firmware: 400 bytes are left with 2 contexts, 1.3 KB with 3. Programs gain more, 7 to 10 % each. The best ratio saves 11.1 KB for the firmware and the TLS program together, but takes far too long. Loops in assembler might save a third of the time, which would still be over 1 s for 2 contexts; not tried.

The Pico cannot use it for programs that the chip has no room to unpack: with 16 KB of heap the tables are too small and the TLS program gets 64,675 bytes instead of 63,594. LZMA would have to stay for these.

LZMA with kinds is the cheap part of it: 1.4 KB less for the firmware and about 1.5 % less for programs in the same time. It needs its own packer, because `lzma` of Python cannot do it. A simpler form of it is [built in now](#built-in-contexts-for-thumb-code-long-branches-steps-for-moved-words).

### Which idea saves how much

Bits counted for the Wi-Fi firmware, with the model of 4 contexts, more exact numbers than a chip would use and a search that does not look at the time:

| idea | bytes |
|---|---:|
| fields of the instruction as contexts, instead of all bits before in the halfword | −1,300 |
| counters that remember how often each bit came, with a learned chance for each such history | −1,600 |
| weights fixed in the unpacker instead of learned while unpacking | 0, and much faster |
| weights that fit only this file instead of several | −140 |
| a check in each slot, so that contexts do not push each other out (128 KB) | −1,000 |
| a 6th to 9th context | −150 to −470 each |
| registers written last, last base register | 0 to −50 |
| last halfword that followed the same halfword or the same two opcodes | −950 |
| base register before the offset | −100 |
| only 2 last distances instead of 4 | −60 |
| the place where the same halfwords came last, as another distance to copy from | 0 |
| other contexts for the flags, lengths and distances | 0 to +500 |
| one flag for "the predicted halfword", instead of 16 bits | +50 |
| the plain mean of the predictions | +6,000 |
| no matches at all, 19 contexts instead of 8 | −350, 1.3 times the bits to decode |

Nothing was gained for LZMA itself by counters that start fast (+250), opcodes before operands with contexts for them (0), or a better search: one with the real adapted costs, repeated 10 times, ends within 0.2 % of what `lzma` finds.

The Wi-Fi firmware as a dictionary for the programs next to it would save 400 to 700 bytes for each.

## Built in: loads from the literal pool

Compilers use the slots of a literal pool mostly in order, so the filter stores the distance from the next unused slot instead of the offset of `LDR Rt, [pc, #n]`. Both directions follow the same rule while walking through the code, so no side data is needed. The walk also knows which words are literals and leaves them alone.

The firmware gets 1,166 bytes smaller and the unpacker 218 bytes larger, so 948 bytes of flash are saved. In an emulator the unpacker runs 1.6 % more code. Not measured on a board.

Packing the pools apart would save only 150 bytes more. Not worth the second stream.

## Built in: the best setting of the encoder for each image

The encoder is free in how it searches for what to copy. `tools/pack.py` tries 2,152 settings of liblzma for each image and keeps the smallest result: three match finders, six depths of the search for the one that mostly wins, and every "nice length" from 5 to 273. Bytes packed as plain LZMA with `lc`, `lp` and `pb` of 1, before and after, with the same filter for code:

| image | bytes | one setting (`bt4`, nice length 273) | the best of all | |
|---|---:|---:|---:|---:|
| our own firmware with TCP/IP | 41,952 | 28,916 | 28,773 | −143 |
| our own firmware with TCP/IP, TLS and HTTP | 92,180 | 60,074 | 59,884 | −190 |
| network program for the vendor firmware with TLS, HTTP and MQTT | 89,282 | 58,026 | 57,805 | −221 |
| the same with `CYW_NET_TIGHT`, without MQTT: the Pico unpacks it | 72,316 | 48,709 | 48,515 | −194 |
| vendor firmware | 224,190 | 114,370 | 114,059 | −311 |
| vendor firmware with Bluetooth | 231,077 | 118,687 | 118,342 | −345 |

That is 0.3 to 0.5 %, and it is where the encoders end that exist:

- The match finder with hashes of 2 bytes (`bt2`) wins for every image, with a nice length of 20 to 27 for programs and about 50 for the firmware, and mostly not at the deepest search. The longest nice length and the deepest search, which sound best, are the worst of all.
- 18 depths instead of 6, and the finders with hash chains too (8,600 settings), find 1 byte more for one of these images.
- The encoder of 7-Zip (`7zz`, with `fb=273` and `mc` up to 1,000,000,000) ends within 20 bytes of liblzma with the same match finder, 3 bytes below it for one image and above for the others. So no other tool is needed, and the build does not depend on one.
- `lc`, `lp` and `pb`: of all 45 that liblzma allows, 1, 1, 1 is the best for four of seven images, and 2, 1, 1 wins 4 to 13 bytes for the others.
- A search of our own with the real costs was within 0.2 % of liblzma before (see above), so none was written.

One search takes 4 to 13 s for a program and 31 s for the firmware on three processors; each image is searched twice, once for each filter (see below). Its result, the setting and not the packed bytes, is kept in `.cache/pack` of the checkout under the hash of the image and of the list of settings. A build of an image that did not change packs once with that setting. The same input gives the same bytes with the same liblzma; another version of liblzma may pack a few bytes differently, and each result is unpacked by the packer before it is used. `tests/packed.py` unpacks every image that a build packed with the code of the chip and of the Pico on a PC.

## Built in: contexts for Thumb code, long branches, steps for moved words

These change the unpacker, so the gain of each stands against its cost there. Bytes packed:

| image | bytes | the best setting, above | now | |
|---|---:|---:|---:|---:|
| our own firmware with TCP/IP | 41,952 | 28,773 | 28,276 | −497 |
| our own firmware with TCP/IP, TLS and HTTP | 92,180 | 59,884 | 59,092 | −792 |
| network program for the vendor firmware with TLS, HTTP and MQTT | 89,282, now 88,535 | 57,805 | 56,516 | −1,289 |
| the same with `CYW_NET_TIGHT`, without MQTT: the Pico unpacks it | 72,316 | 48,515 | 47,860 | −655 |
| vendor firmware | 224,190 | 114,059 | 113,144 | −915 |

| change | what it saves | what it costs in the unpacker |
|---|---|---|
| contexts from the kind of a byte | 260 to 530 for a program, 850 for the firmware | about 40 bytes of code, 72 bytes more to work in |
| targets of `B.W` absolute, like those of `BL` | 60 to 125 for a program, 17 for the firmware | one mask is different |
| targets of long conditional branches absolute, chosen for each image | 100 to 180 for our own code; the vendor firmware would grow by 250 to 280 and leaves it out | about 60 bytes of code |
| the list of moved words as steps of one byte, packed with the image | 730 for the TLS program, 500 with `CYW_NET_TIGHT` (our own firmware has no such list) | about 10 bytes of code |
| no end mark | 5 to 6 | none |

**Kinds.** LZMA takes the chances of a byte and of the flags and lengths around it from the address (`lp`, `pb`) and the top bits of the byte before (`lc`). Now they come from what the byte is part of: the low or high byte of the first or second halfword of an instruction. A halfword from 0xe800 on begins an instruction of 32 bits; the unpacker keeps that in two bits, and takes data for code. Following literal pools as the filter does (6 or 8 kinds) gains nothing more with the same memory. More sets of chances would gain more and cost memory, which decides who can unpack a program: with the top bit of the byte before (8 sets, 6 KB more) 70 to 140 bytes, with literals known too (12 sets, 12 KB more) 100 to 320.

The choices what to copy still come from liblzma. `tools/thumb_lzma.py` reads them from its stream and codes them again with these contexts, so they were made for the costs of plain LZMA; an own search was not written.

**Branches.** Short branches (`B`, `Bcc`, `CBZ`) get worse with absolute targets for every image, by 20 to 1,600 bytes. Long conditional ones help our code and harm the vendor firmware, so the packer tries both and says which in the first packed byte, which was always 0 before.

**Cost.** The unpacker of the chip has 1,936 bytes instead of 1,780, and works in 8,520 bytes instead of 8,448. The one of the Pico has 190 to 280 bytes more and takes 13,240 bytes of heap instead of 13,012. Counted in an emulator of the Cortex-M3, the chip runs 0 to 2.4 % more instructions (17.0 instead of 16.8 million for our firmware with TLS, 34.0 instead of 33.2 for the vendor firmware), so by calculation the firmware starts 0.01 s later and a program less than that. Measured on a Pico W, old and new in turns on the same board: unpacking the vendor firmware takes 491.4 instead of 474.7 ms (3.5 % more; its whole start 1,217.7 instead of 1,208.1 ms), and `cyw_net_start()` of our own firmware with TLS 393.1 instead of 389.3 ms (1.0 % more). The real unpacker with its job ran in the emulator with three of these images and moved the 777 words of one; the move itself is also tested on the PC.

Measured for this and not built:

- **The order in which the linker places functions and data** (our own firmware, really linked again for each order): the order of today, file after file, is near the best; functions by name or size are 350 to 700 bytes worse, a random order 1,300. Chaining the functions inside each file by how well they pack behind each other, and the constants the same way, saves 232 of 59,884 bytes and 64 of 28,776, with a second link. Constants before the code: 130 more, but `start.c` takes `_etext` for the end of the code. `*(SORT(.rodata*))` alone: 76 and 4, near the noise of the encoder search (20). The gap after the vectors costs 44 packed bytes, padding between functions 28.
- **Code and data with contexts of their own** (the end of the code told to the unpacker): 10 to 40 bytes.
- **The earlier codecs with mixed contexts** on today's images of our own firmware, which is the only image then and so within the time: 56,286 and 26,547 bytes with 2 contexts, 55,752 and 26,235 with 3. That is 2.8 to 3.3 KB less than now for TLS, of which the unpacker takes back 1.2 to 1.4 KB, for 2.3 to 2.8 times the start time and 135 KB to work in.

## Built in: the Pico unpacks what the chip cannot

To unpack itself, a program needs room for the packed and the unpacked image in its own memory. A large one with few variables has none and used to be stored as it is. Now `tools/chip_build.py` packs it for the Pico (`pico/bus/cyw_unpack.c`), which unpacks it in parts of 256 bytes while it loads. It can copy only from the last 4 KB, which costs little:

| copies from the last | Wi-Fi firmware | network program with nearly all options, 163,128 bytes |
|---|---:|---:|
| 4 KB | 118,851 | 107,450 |
| 8 KB | 117,394 | 106,447 |
| 16 KB | 116,291 | 105,738 |
| any distance | 114,484 | 104,604 |

The list of moved words is not packed then, because it is needed from the first part on. The code on the Pico takes 2.8 KB of flash, only if a program needs it. This saves flash, not memory in the chip: the program still has to fit there.

`cyw_run()` on a Pico W at 125 MHz, in ms, at least 6 starts each:

| program | bytes | packed | plain | the chip unpacks it | the Pico unpacks it |
|---|---:|---:|---:|---:|---:|
| network stack with TLS, HTTP and MQTT, smallest buffers | 96,568 | 63,836 | 85 | 358 (buffers 6 KB larger) | 603 |
| `tests/firmware/large.c`, just below and just above the limit | 87,496 | 57,088 and 55,244 | 67 | 361 | 599 |
| 334 KB without the Wi-Fi firmware (`cyw_host`) | 333,672 | 227,532 | 114 | no room | 2378 |

The sizes and times in this table are from before the search for the best setting and the contexts for Thumb code; `large.c` has 87,600 bytes now and packs to 56,352 for the chip and 61,516 for the Pico. Not measured again on a board.

It needs 13,240 bytes of heap in one piece. `tests/firmware.py` tests both sides of the limit, damage and too little heap.

## gzip for HTTP

DEFLATE is the method of gzip, which nearly all web servers can send. `pico/inflate` unpacks it on the Pico: DEFLATE alone or in
the wrappers of gzip and zlib, whose checksums and lengths it compares. Our own code, no heap, no recursion, input and output in
pieces of any size. The HTTP client uses it with the CMake option `CYW_NET_HTTP_GZIP`, see `http_unpack_window()` in
[cyw_http.h](../pico/http/cyw_http.h). Not run on a board yet.

| | |
|---|---:|
| code, Cortex-M0+, `-Os`, the unpacker alone | 3,125 bytes |
| flash that the option adds to `web_server`, built as the project builds (`-O3`), with the part in HTTP | 10,400 bytes |
| RAM of the Pico, always: state and tables | 2,244 bytes |
| RAM while a reply is unpacked: the window, from the program | 32,768 bytes |
| instructions for each byte that comes out: text (these documents), C source, JSON, a chip program | 78, 68, 57, 107 |
| time for 1 MB that comes out, calculated: text, JSON | 1.25 s, 0.9 s |

The instructions were counted in an emulator of the Cortex-M0+, with input in pieces of 1460 bytes and output in pieces of 1024.
The time takes 16 ns for each instruction at 125 MHz. That is what the LZMA unpacker of the Pico needs: 30.6 million instructions
for 91 KB counted in the same way, and 0.52 s measured on a board for 97 KB. So text comes out at about 800 KB/s, which is
280 KB/s on the air. Our TCP carries 195 to 410 KB/s: with gzip a long text is not faster, but the radio works for a third of the
bytes.

**The window.** A server may copy from up to 32 KB back, and a client cannot ask for less. The unpacker takes any size. A copy
from farther back than the window ends the body with `EMSGSIZE` at that place, and all bytes before were right; never does a wrong
byte come out because of it. What `zlib` packs for a smaller window (`wbits`) fits in that window, and a body that is only stored
needs one byte. In practice a server uses all 32 KB for every body longer than that.

**Damage.** A body is given to the program while it comes, and the checksum stands at its end. So `cyw_recv()` returns 0 only
after a right checksum and length, and `EPROTO` otherwise, and the bytes before an `EPROTO` may be wrong. Bytes after the end of
the packed body, and a second packed body after the first, are `EPROTO` too, as in curl.

**Time.** A packed body can be megabytes that unpack to nothing (empty blocks), and each of its bytes costs far more time
than a byte that is only copied. So `cyw_recv()` looks at the clock after every 256 packed bytes: when the time limit of the
call (`SO_RCVTIMEO`) is over and no byte has come out, it returns `EAGAIN`, as it does when nothing comes from the network, and
the next call goes on where this one stopped. A call that does not wait (`O_NONBLOCK`, `MSG_DONTWAIT`) unpacks at most 256
packed bytes that give nothing. Without a time limit the call works until a byte comes out or the body ends.

Short codes are found with a table of 512 entries, longer ones bit by bit. Without the table the state is 1.1 KB and the code
0.5 KB smaller, and a chip program took 255 instead of 174 instructions for each byte (both with `-Os`).

Tests: `tests/deflate_native.py` compares with zlib; 8 minutes of libFuzzer against zlib (3.2 million inputs, every size of
window) found nothing. `tests/http_native.py` has the client.

## DEFLATE for our own firmware: measured, LZMA stays

The same unpacker could unpack the program for the chip while the Pico loads it, as `pico/bus/cyw_unpack.c` does with LZMA. It
was tried with a copy of that file. Our firmware with TCP/IP and TLS (`tests/tls`, 91,396 bytes), all after the filter for code:

| | packed | instructions of the Pico | RAM of the Pico | start, calculated as above |
|---|---:|---:|---:|---:|
| LZMA, the chip unpacks: now | 59,005 | none | none | 0.36 s measured for 97 KB |
| LZMA, the Pico unpacks, copies from 4 KB | 60,137 | 30.6 million | 13 KB | 0.60 s measured for 97 KB |
| DEFLATE by `zopfli`, copies from 32 KB | 64,257 | 11.8 million | 35 KB | about 0.27 s |
| DEFLATE by `zlib -9`, copies from 32 KB | 65,384 | 11.2 million | 35 KB | about 0.26 s |
| DEFLATE by `zlib -9`, copies from 4 KB | 66,101 | 11.2 million | 6.5 KB | about 0.26 s |

Not packed it starts in 0.08 s. `zopfli` cannot be told to copy from less than 32 KB.

**LZMA stays.** DEFLATE is 5.3 KB or 9 % larger, 7.1 KB with a window of 4 KB, and takes heap of the Pico where the chip now
unpacks in its own memory. Its unpacker is not smaller either: 3.1 KB against 1.8 KB in the chip, and it is shared with HTTP only
in builds that have `CYW_NET_HTTP_GZIP`. What it gains is about 0.1 s of the start, and both are far below the limit of 1 s.
For the vendor firmware DEFLATE would cost 14 KB (128,376 against 114,483). Our server can send pages that were packed when the
program was built, which needs no unpacker.

## Ideas not measured

- **The ROM of the chip as a dictionary, read by the packer from the board.** The unpacker can copy from the ROM, which costs no flash, and firmware in RAM often contains changed copies of ROM functions. The ROM may differ between revisions of the chip, so the packer reads it from the very board it packs for, through `tools/monitor`. Such an image fits only chips with the same ROM: the unpacker has to compare a CRC of the parts it uses before it starts, and the option has to stay off by default. The revision (`CC_CHIP_ID`, bits 19:16) helps to explain a failure, but does not prove that the ROM is the same. Only for the Wi-Fi firmware, not for programs next to it, because the running firmware patches the ROM. The ROM itself must not be published. `python tools/rom_gain.py PORT` measures what it would save, `tools/rom_dump.py` compares boards. Measured on a Pico W: 98,886 bytes with the ROM as it is, 15,598 less than now, and 95,148 with the code in the ROM filtered too, 19,336 less; both without the larger unpacker. Learning the probabilities from the ROM would add only about 250. Two Pico W had the same ROM (revision 5); a Pico 2 W was not compared.
- **Starting probabilities fitted to the file.** LZMA starts every probability at one half. Stored starts cost bytes themselves, so only a few are worth it.
- **A neural predictor** is unlikely to pay: its weights would have to be stored too.

## What did not work

- **Swapping the bytes of a halfword**, so that the opcode comes before its operands: 2.7 KB worse with every setting tried.
- **Hashed contexts in 128 KB**, see above. More contexts make it worse, because they push each other out. With a check in each slot they do not.

## To keep in mind

- The unpacker now takes about 23 CPU cycles per bit that comes out (0.43 s at 96 MHz). Mixing several predictions would take several times as long.
- The host waits for a packed program as long as 1000 CPU cycles for each byte take (`unpack()` in `pico/bus/cyw_host.c`). By counting instructions in an emulator, 260 KB of which 200 KB cannot be packed need about 280 for each. A much slower unpacker needs a longer limit.
