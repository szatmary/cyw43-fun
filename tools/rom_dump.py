"""Reads the ROM of the Wi-Fi CPU and compares chips, through a Pico that runs examples/monitor. Needs pyserial.

    python tools/rom_dump.py read PORT pico_w.json [--dump FILE]     revision and a CRC-32 for every 4 KB
    python tools/rom_dump.py compare pico_w.json pico2_w.json ...    which parts of the ROM differ

The report holds no ROM contents and may be passed on. The ROM itself is written only with --dump. It belongs to the
vendor: keep it to yourself. So --dump refuses a file inside this repository."""

import argparse, hashlib, json, pathlib, sys, zlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
START, SIZE, BLOCK = 0x800000, 0xA0000, 4096  # one block is one batch of the monitor
PATCH, PATCH_ON = "SOCSRAM_PATCH_CONTROL", "SOCSRAM_PATCH_CONTROL.ON"


def read_block(c, a):
    """4 KB as the CPU of the chip sees them, or None if not every word answers"""
    from cyw import R32

    words = c.ops([(R32, a + i, 0) for i in range(0, BLOCK, 4)])
    return None if c.faults else b"".join(w.to_bytes(4, "little") for w in words)


def read_rom(c, progress=lambda done: None):
    """-> report, ROM. The chip must be up. Every block is read twice"""
    from cyw import FIELD, R32, W32

    chip = c.r32("CC_CHIP_ID")
    v = c.ops([(R32, PATCH, 0)])[0]  # patches would show RAM in place of the ROM
    c.ops([(W32, PATCH, v & ~FIELD[PATCH_ON][1])])
    rom, crcs = b"", []
    for a in range(START, START + SIZE, BLOCK):
        d = read_block(c, a)
        if d != read_block(c, a):
            raise SystemExit(f"rom_dump.py: 0x{a:x} reads differently the second time, check the board and its cable")
        crcs.append(None if d is None else f"{zlib.crc32(d):08x}")
        rom += bytes(BLOCK) if d is None else d
        progress(a + BLOCK - START)
    report = {
        "chip": chip & 0xFFFF,
        "revision": chip >> 16 & 15,
        "chip_id": f"{chip:08x}",
        "cpu_id": f"{c.ops([(R32, 0xE000ED00, 0)])[0]:08x}",
        "radio_fingerprint": f"{c.rom_hash():08x}",  # as cyw_radio_start() checks it
        "start": START,
        "block": BLOCK,
        "sha256": hashlib.sha256(rom).hexdigest(),
        "crc32": crcs,  # null: nothing answers there
    }
    return report, rom


def read_board(port):
    """-> report, ROM of the board at this port"""
    sys.path.insert(0, str(ROOT / "python"))
    from cyw import Chip

    c = Chip(port)
    c.up()
    try:
        return read_rom(c, lambda n: print(f"\r{n // 1024} of {SIZE // 1024} KB", end="", file=sys.stderr, flush=True))
    finally:
        print(file=sys.stderr)
        c.down()


def differences(a, b):
    """[(from, to)] address ranges, whole blocks"""
    if (a["start"], a["block"], len(a["crc32"])) != (b["start"], b["block"], len(b["crc32"])):
        raise SystemExit("rom_dump.py: the reports cover different addresses, read both again")
    out = []
    for i, (x, y) in enumerate(zip(a["crc32"], b["crc32"])):
        at = a["start"] + i * a["block"]
        if x == y:
            continue
        if out and out[-1][1] == at:
            out[-1] = (out[-1][0], at + a["block"])
        else:
            out.append((at, at + a["block"]))
    return out


def compare(files):
    """Prints the differences from the first report -> True if all are the same"""
    reports = [json.loads(pathlib.Path(f).read_text(encoding="utf-8")) for f in files]
    first, same = reports[0], True
    for f, r in zip(files, reports):
        print(f"{f}: chip {r['chip']} revision {r['revision']}, radio part {r['radio_fingerprint']}, ROM {r['sha256'][:16]}")
    for f, r in zip(files[1:], reports[1:]):
        d = differences(first, r)
        same &= not d
        print(f"{f}: " + ("same ROM as " if not d else "differs from ") + str(files[0]))
        for a, b in d:
            print(f"    0x{a:x} to 0x{b - 1:x}")
        if d and r["chip_id"] == first["chip_id"]:
            print("    although the revision is the same: the revision alone does not tell these chips apart")
    return same


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    s = p.add_subparsers(dest="what", required=True)
    r = s.add_parser("read")
    r.add_argument("port")
    r.add_argument("report", type=pathlib.Path)
    r.add_argument("--dump", type=pathlib.Path, help="also write the ROM itself to this file")
    s.add_parser("compare").add_argument("reports", nargs="+")
    a = p.parse_args()
    if a.what == "compare":
        if len(a.reports) < 2:
            p.error("compare needs at least two reports")
        sys.exit(not compare(a.reports))
    if a.dump and ROOT in a.dump.resolve().parents:
        p.error("--dump: the ROM belongs to the vendor, choose a file outside of this repository")

    report, rom = read_board(a.port)
    a.report.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    missing = report["crc32"].count(None)
    print(f"chip {report['chip']} revision {report['revision']}, ROM {report['sha256'][:16]}, report in {a.report}")
    if missing:
        print(f"{missing} of {len(report['crc32'])} blocks do not answer, they are null in the report and zeros in the dump")
    if a.dump:
        a.dump.write_bytes(rom)
        print(f"ROM in {a.dump}: do not publish it")


if __name__ == "__main__":
    main()
