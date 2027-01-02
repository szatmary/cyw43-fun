# The ROM patches of the vendor Wi-Fi firmware

What the CYW43439 Wi-Fi firmware changes in the chip's mask ROM when it loads into RAM: which ROM code it
replaces, how, and whether any of it is a fix for the behaviour of particular access points that our own
firmware ought to copy. Read [vendor-firmware.md](vendor-firmware.md) and
[vendor-firmware-wifi.md](vendor-firmware-wifi.md) first; the evidence markers (**measured**, **code**,
**earlier**, **guess**) are theirs. Nothing of the vendor's code or tables is reproduced here; what is given is
addresses, counts, the names the vendor's own strings carry, and the conclusions, so each can be checked against
the ROM dump (`rom.bin`, 655 360 B, sha256 and all 160 block CRCs verified against `rom.json`) and the firmware
image `w.raw` (7.95.49, the build pico-sdk loads).

The short answer the task asked for: **the Wi-Fi "ROM patches" are not a curated list of access-point
workarounds.** They are the vendor's ROM-offload build: the resident RAM image is a newer rebuild of the ROM's
own modules, and the patch table redirects every module function whose rebuilt copy the vendor wants to run
instead of the frozen ROM copy. The differences are dominated by stripped console logging, compiler/inlining
changes, and ordinary version drift between the 2021 ROM and the RAM build. There is **no per-vendor quirk
table, no buggy-AP list, and no access-point address special-casing** anywhere in the image. So there is very
little in the patch set to mirror that is not already the known gap list at the end of
[vendor-firmware-wifi.md](vendor-firmware-wifi.md).

## The mechanism (measured + code)

Two mechanisms join the ROM and the RAM image; both were read in the image and checked against the ROM dump.
The Cortex-M3 **flash patch and breakpoint unit is not used** — the firmware never writes `FP_CTRL`
(`0xE0002000`) or any comparator (the only `0xE0002000` byte sequences in the image are instruction encodings
`movs r0,#0; b.n`, at odd offsets, not literal loads). This is unlike the Bluetooth side's config-patch-table and
confirms the Wi-Fi side works a third way.

### 1. The SOCSRAM hardware patch table — whole-function replacement

The RAM core has a hardware patch unit at the SOCSRAM core registers (base `+0x28..+0x34`, i.e.
`SOCSRAM_PATCH_CONTROL` `0x18004028`, `_BASE`, `_INDEX`, `_LINE`; measured, [registers.md](registers.md)). It
replaces aligned **8-byte blocks of ROM** with RAM contents when a ROM address is fetched. The firmware fills
it during start: the installer is at image `0x170e0`, the per-entry write helper at `0x16ff4`, the enable at
`0x17016`/`0x1702a` (code). The base register is written as an offset from the SOCSRAM core pointer found by the
backplane walk, which is why `0x18004028` does not appear as a literal in the image.

The table it reads from is an array of **12-byte entries `{ROM address (4), length in 8-byte units (4), RAM
data pointer (4)}`** at image **`0x1000`**, ending at `0x1390` (the first vector-table word points at it). There
are **76 entries** in `w.raw` (measured by parsing the table; the count 76 matches the "earlier" figure in
[vendor-firmware.md](vendor-firmware.md)). **Every one of the 76 has length 4 (one 8-byte block) and every one
patches the 8 bytes at a ROM function's entry**, where the first 4 bytes decode to a `b.w` that lands inside the
RAM image (`text`/`init`). So each entry is a **whole-function replacement**: the ROM function's first
instruction becomes a jump to a reimplementation in RAM, and the ROM body below it is dead. (The installer
preserves the 4 trailing bytes of the 8-byte block that the `b.w` does not use — the copy-with-overlap logic at
`0x16e44` — so a patch never corrupts the instruction after the branch when the ROM target is not 8-byte
aligned.)

### 2. The RAM jump-stub table — how the ROM calls forward into RAM

Where ROM code must call a routine that lives in RAM, it calls through a fixed **stub** at the tail of the ROM
(`0x8920ac`–`0x892b0c`): each stub is `push {r4,lr}; ldr r4,[pc]; ldr r4,[r4]; str r4,[sp,#4]; pop {r4,pc}`
that reads a function pointer from a **low RAM slot** (`0x100`–`0x398`, one word each) and tail-jumps through
it. There are **167 stubs / slots**. The RAM image fills the slots during start. **84 slots hold a real RAM
function; 83 hold a single common address (`0x1bc4`, a "feature not built in" stub that logs and returns
failure)** — those 83 are the hooks for features this build does not include. The live slots carry the RTE
console/malloc hooks, the crypto/bignum helpers, the event and key callbacks, and the A-MSDU/A-MPDU glue (the
full slot→function→caller map is in `patched.json`, below).

### How we know each claim

- 76 patch entries, their ROM targets and the `b.w` destinations: parsed from the table at image `0x1000` and
  decoded; the branch-target decoder was checked against `tools/wifi_firmware.py`'s own `branch()`. **code.**
- The installer and enable path (`0x170e0`, `0x16ff4`, `0x17016`): read in the disassembly. **code**; the
  registers it writes are **measured** in [registers.md](registers.md).
- 167 stubs, 84 live / 83 not-built-in: found by the fixed stub byte pattern in the ROM and reading each slot's
  word in the RAM image. **code.**
- FPB unused: searched both images for `FP_CTRL`/comparator writes, none found. **code.**

## The 76 patches by module (code)

Grouped by the ROM module each entry falls in (module ranges from [vendor-firmware.md](vendor-firmware.md); a
name in *italics* is the vendor's own `__FUNCTION__` string recovered from a literal in that function, so it is
firm; the others are known only to the module):

| count | module (ROM range) | what the patched entries are | class |
|---:|---|---|---|
| 14 | wlc core (`0x81a000`) | *wlc_watchdog*, *wlc_bcn_prb_body*, *wlc_dotxstatus*, *wlc_ht_update_scbstate*, *wlc_sendassocreq/auth/probe*, the data RX path *wlc_recvdata_ordered* (`0x82f2c0`) and the scan/beacon parse helpers | rebuild; a few bug-fix candidates (see below) |
| 15 | LCN20 PHY (`0x86b000`) | *wlc_lcn20phy_load_tx_gain_table*, *…populate_tx_iqlo_comp_tables*, *…tssi_setup*, *…start_tx_tone*, *wlc_phy_noise_sample_request_external*, TSSI/power-LUT setup | calibration/radio housekeeping |
| 12 | SAE / WPA3 (`0x87d000`) | the SAE commit/confirm and anti-clogging routines | feature (WPA3), rebuilt |
| 5 | assoc/auth (`0x844000`) | *wlc_assocresp_client*, *wlc_authresp_client* (parse the AP's responses), *wlc_wpa_auth_recveapol/sendeapol*, *wlc_auth_wpapsk_start*, *wlc_auth_join_complete* | rebuild; STA-side parse = fix candidates |
| 5 | libc/bignum/crypto (`0x800000`) | the modular-arithmetic / key-schedule routines (one drops a ROM `mod_inv` for a RAM one) | crypto library, rebuilt |
| 5 | bmac (`0x84c000`) | *wlc_bmac_iovars_dispatch* and MAC bring-up/bsscfg-enable helpers | housekeeping |
| 5 | events/bsscfg/FBT (`0x85b000`) | *wlc_fbt_bsscfg_init*, *wlc_fbt_recv_overds_resp*, event/bsscfg glue | feature (802.11r), rebuilt |
| 4 | supplicant (`0x885000`) | *wlc_wpa_sup_eapol*, *wlc_sup_init* and the PSK-start path | rebuild; handshake = fix candidate |
| 3 | AP (`0x83fa00`) | *wlc_ap_process_assocreq(_done)*, *wlc_ap_authresp* (AP-side parse of a station's request) | rebuild; AP-side parse |
| 2 | BT coex (`0x851800`) | coex gain/arbitration helpers | housekeeping |
| 1 each | offload/crypto-rom, AMPDU, channel/country/CAC, key mgmt, mcnx/MFP, pktfilter/scb | *wlc_cac_write_ric* and one function each in those modules | mixed |

The per-entry list, with the ROM address, the recovered name, the versions it is patched in, and the RAM
replacement address per version, is written for the other agents as `$B/rompatchwork/patched.json`.

### Why "rebuild, not fix" is the honest reading (measured)

For every patched pair I extracted the multiset of **call targets** and **string literals** each side uses (this
cuts through register-allocation noise, which otherwise swamps an instruction diff of a recompiled function).
The result is the same across almost all 76:

- The RAM version **removes the calls to the console `printf` (`0x8070f8`) and the debug format strings** that
  the ROM version carries. `tools/wifi_firmware.py` itself neutralises that same `printf`. So the RAM build is
  compiled with `BCMDBG` logging reduced — a build-config difference, not a behaviour change.
- The RAM version **calls small RAM helper functions where the ROM had the same work inlined** (e.g. the
  one-line bit-field reads at `0x10b90`, `0x2efc`, the flag-set at `0x11710`) — a compiler/inlining difference.
- What remains — the compares against the same constants and the calls to the same ROM functions — is
  structurally the ROM function. No patched entry introduces a comparison against a vendor OUI, an AP MAC
  prefix, or a "known-bad" capability value.

This is consistent with the build banner `…-roml-…` ("ROM offload"): the resident image is the offloaded,
rebuilt half of the same source tree the ROM was frozen from.

## Version drift: the newest fixes (code)

The three images patch slightly different sets. Comparing 7.95.49 (`w.raw`, 2021), 7.95.59 (`yn.raw`, 2022) and
7.95.61 (`wb.raw`, 2023):

- 7.95.49 patches the **individual** STA/AP response handlers *wlc_assocresp_client*, *wlc_authresp_client*,
  *wlc_ap_authresp*, *wlc_ap_process_assocreq* and `0x81d000`.
- 7.95.59/.61 **do not** patch those four; they patch the common management-frame dispatcher *wlc_recv_mgmt_ctl*
  (`0x8206e8`) upstream of them instead — a refactor that moved the changed code up into the classifier — plus
  `0x82c428` (iovar/bsscfg dispatch), `0x865f78` (**MFP** protected-management-frames + mcnx + p2p),
  `0x86d330` (`wlc_phy_init`/`wlc_phy_ioctl`) and `0x874a14` (LCN20 radio tuning / dummy-tx).
- 7.95.61 additionally patches `0x8770a0` (wake-on-WLAN packet filter / OKC).

So the most recent changes are concentrated in the **control plane** (iovar/bsscfg, MFP, management-frame
dispatch) and the **PHY** (init, tuning). None reads as a single nameable access-point workaround; they are the
ordinary 2021→2023 evolution of those modules. These are the entries worth re-reading if a specific interop bug
ever turns up, which is why `patched.json` records the per-version set.

## No vendor-quirk table, no per-AP special-casing (measured)

The task asked to look outside the patch mechanism for per-vendor knowledge. I searched both the ROM and the RAM
image for vendor OUIs and quirk strings:

- The only OUIs present are the **standard** ones: `00:50:f2` (Microsoft — WPA1 and WMM/WME elements),
  `00:0f:ac` (IEEE — RSN/WPA2), `00:90:4c` and `00:10:18` (Broadcom's own pre-standard **HT capability** vendor
  IE, `brcm_ie`), and `50:6f:9a` (Wi-Fi Alliance — P2P/WPS). The handful of other three-byte matches are
  coincidental byte sequences, not tables.
- The `00:90:4c`/`brcm_ie` handling (`wlc_read_brcm_ht_cap_ie`, called from the mgmt dispatcher) is Broadcom
  advertising and parsing its **own** proprietary HT element — capability negotiation, not a bug workaround.
- There are **no** strings such as "quirk", "workaround", "interop", "buggy", "legacy AP", and **no** code that
  compares an access point's address against a prefix table.

So there is no hidden per-vendor fix table to mirror. **measured** (string and byte search of both images).

## What our own firmware does, and what to mirror

Our firmware (`firmware/wifi/`) is a clean-room stack: it parses beacons, association and authentication
responses itself (`join.c`, `parts.c`), runs its own four-way handshake and WPA3 (`wpa.c`, `sae.c`), and never
calls these ROM `wlc_*` functions. So for every patched entry the state of our firmware is **"not present — our
own implementation instead"**; the real question is whether our code has the equivalent behaviour, and since
the patches are rebuilds of standard behaviour, the answer is that our code should implement the **standard**,
which it already aims to. There is **no patched entry that encodes a non-standard fix we are missing.**

One useful safety result for the ROM routines we *do* call (for the `romsweep` work): **none of the 18 ROM
entry points in `firmware/base/rom.h`** (AES, SHA-1/256, MD5, CRC32, and the LCN20 PHY/radio routines
`cyw_radio_start()` uses) **is patched, and none directly calls a patched entry or a live stub.** So those ROM
calls run the genuine ROM code with the vendor firmware absent, as our code assumes. **code** (checked every
rom.h address against the patch set and the one-hop ROM call graph).

### Ranked: to mirror in our firmware

Given the finding, the patch set yields **no new, concrete item to mirror** beyond the efficiency gaps already
tracked in [vendor-firmware-wifi.md](vendor-firmware-wifi.md#take-over-ordered-by-use-for-efficiency) (hardware
acknowledge, sleep between beacons, rate from feedback, A-MPDU). The candidates the patch set *suggests*
looking at, none of which is a clear win to implement now, are:

1. **Management-frame class checks in `wlc_recv_mgmt_ctl`** (the dispatcher the newer firmware patches). If we
   ever see an AP whose disassoc/deauth from a non-AP SCB, or a beacon on the wrong channel, confuses our join,
   this is where the vendor handles it. *Test with `tests/virtual`: a virtual AP that sends a deauth with a
   spoofed non-BSSID source, or a beacon whose DS-parameter channel differs from the one it is heard on, and
   check our `join.c` ignores them.* Rough size: a few lines of guard in `join.c`/`link.c`. **Reading uncertain
   — listed, not implemented.**
2. **MFP / protected management frames** (`0x865f78`, patched in the newer builds). Our `protect.c` handles the
   data-frame side; full MFP (SA-Query, BIP-protected deauth) is a feature we have not committed to. This is a
   feature to add when we want WPA3-only networks that require MFP, not a patch to mirror. **Trade-off (size) —
   listed.**
3. **STA-side response parsing hardening** (`wlc_assocresp_client`/`wlc_authresp_client`). Our `parts.c` already
   bounds-checks IEs; there is nothing the vendor does here that is non-standard. No action.

Nothing here is small-and-clear enough to implement with a failing virtual test that proves a real defect in our
firmware, so per the task I am **listing these for main and implementing none**. If main wants one pursued, item
1 (the dispatcher guards) is the only one that is a plausible real-AP robustness gap rather than a feature.

## What stays unknown / open

- For the ~60 patches classed "rebuild/housekeeping" I did not prove, function by function, that the RAM body is
  behaviourally identical to the ROM body — only that the call/string/constant signature matches after removing
  logging and inlining noise. A hidden one-instruction fix inside a recompiled function would not show in that
  signature. The version-differential entries (the list above) are the ones where such a fix is most likely, and
  they are recorded in `patched.json` for a later close read.
- The two drastically different byte counts I first saw for `0x84d9fc` and `0x85190c` were an artefact of the
  length heuristic, not gutted functions; both are ordinary rebuilds (same call signature).
