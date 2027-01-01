"""How much RAM does the vendor Bluetooth firmware leave free? Needs pyserial and a board that runs examples/monitor.

    python tests/bt_ram.py PORT [--report bt_ram.json] [--seconds 10] [--connect 60]

The firmware reads and writes its RAM itself, with Broadcom's HCI commands. Blocks that never change are filled with a
pattern, then the firmware has to work. What breaks it or does not keep the pattern is in use. --connect: at the end a
PC connects too: with bleak installed this one, otherwise connect a phone to "bt_ram". Takes up to an hour.
The report holds addresses only, no contents. Needs PICO_SDK_PATH."""

import argparse, asyncio, json, pathlib, struct, sys, threading, time

ROOT = pathlib.Path(__file__).resolve().parent.parent
AREAS = [(0xD0000, 0xD8000), (0xD8000, 0xE0000), (0x200000, 0x220000)]
BLOCK = 1024
PART = 240  # bytes in one command; the answer must fit in an event of 255
NAME = b"bt_ram"
READ_RAM, WRITE_RAM = 0xFC4D, 0xFC4C
NEED = 60 * 1024  # BTstack with pairing, as measured in modules/bluetooth


class Dead(Exception):
    pass


def pattern(a, n):
    return b"".join(struct.pack("<I", (x * 0x9E3779B1 ^ 0xA5C35A3C) & 0xFFFFFFFF) for x in range(a, a + n, 4))


class Firmware:
    """The running vendor firmware, as its HCI host"""

    WAIT = 2.0  # seconds for an answer

    def __init__(f, chip):
        f.c, f.heard, f.links, f.ended, f.packets = chip, 0, 0, 0, 0
        chip.up()
        chip.bt_firmware()
        f.must(0x0C03)

    def pump(f):  # takes what the firmware sends; -> answers to commands as (command, status and values)
        out = []
        for kind, p in f.c.hci_recv():
            if kind == 2:
                f.data(p)
            elif kind != 4:
                continue
            elif p[0] == 0x0E:
                out.append((p[3] | p[4] << 8, p[5:]))
            elif p[0] == 0x0F:
                out.append((p[4] | p[5] << 8, p[2:3]))
            elif p[0] == 0x05:
                f.ended += 1
            elif p[0] == 0x3E and p[2] in (1, 10) and not p[3]:
                f.links += 1
            elif p[0] in (0x02, 0x22, 0x2F) or p[0] == 0x3E and p[2] == 2:
                f.heard += 1
        return out

    def data(f, p):  # every ATT request gets "attribute not found", so that the PC is content with an empty device
        f.packets += 1
        if len(p) < 9 or p[6:8] != b"\4\0" or p[8] & 1 or p[8] & 0x40 or p[8] == 0x1E:
            return
        handle = (p[0] | p[1] << 8) & 0xFFF
        if p[8] == 2:
            m = struct.pack("<BH", 3, 23)  # the packet size
        else:
            m = bytes([1, p[8]]) + (p[9:11] + b"\0\0")[:2] + b"\x0a"
        f.c.hci_send(2, struct.pack("<HHHH", handle, len(m) + 4, len(m), 4) + m)

    def command(f, op, d=b""):  # -> status and values
        from cyw import CywError

        try:
            f.c.hci_send(1, struct.pack("<HB", op, len(d)) + d)
            end = time.monotonic() + f.WAIT
            while time.monotonic() < end:
                for o, answer in f.pump():
                    if o == op:
                        return answer
        except (CywError, IndexError, struct.error) as e:
            raise Dead(f"command {op:04x}: {e}")
        raise Dead(f"command {op:04x}: no answer")

    def must(f, op, d=b""):
        r = f.command(op, d)
        if not r or r[0]:
            raise Dead(f"command {op:04x}: status {r[0] if r else None}")
        return r[1:]

    def read(f, a, n):
        out = b""
        while len(out) < n:
            k = min(PART, n - len(out))
            d = f.must(READ_RAM, struct.pack("<IB", a + len(out), k))
            if len(d) != k:
                raise Dead(f"{a + len(out):x}: {len(d)} bytes instead of {k}")
            out += d
        return out

    def write(f, a, d):
        for i in range(0, len(d), PART):
            f.must(WRITE_RAM, struct.pack("<I", a + i) + d[i : i + PART])

    def advertise(f, on):
        if on:
            f.command(0x2006, struct.pack("<HHBBB6sBB", 0xA0, 0xA0, 0, 0, 0, bytes(6), 7, 0))
            d = b"\2\1\6" + bytes([len(NAME) + 1, 9]) + NAME
            f.command(0x2008, bytes([len(d)]) + d.ljust(31, b"\0"))
        return f.command(0x200A, bytes([on]))

    def work(f, seconds):
        """-> statuses of all commands, to compare with a run without changes"""
        f.must(0x0C03)
        s = []

        def do(op, d=b""):
            s.append(f.command(op, d)[0])

        do(0x0C01, b"\xff" * 8)  # all events
        do(0x2001, b"\xff" + bytes(7))
        do(0x0C13, NAME.ljust(248, b"\0"))
        do(0x0C56, b"\1")  # simple pairing
        do(0x0C52, bytes([0, len(NAME) + 1, 9]) + NAME + bytes(240 - 2 - len(NAME)))  # extended inquiry response
        do(0x0C45, b"\2")  # inquiry with names
        do(0x0C1A, b"\3")  # can be found and connected over classic
        do(0x0401, b"\x33\x8b\x9e" + bytes([max(1, int(seconds / 3 / 1.28)), 0]))
        end = time.monotonic() + seconds / 3
        while time.monotonic() < end:
            f.pump()
        f.command(0x0402)  # it may have ended already
        s.append(f.advertise(True)[0])
        do(0x200B, struct.pack("<BHHBB", 1, 0x60, 0x60, 0, 0))
        do(0x200C, b"\1\0")
        end, n = time.monotonic() + seconds * 2 / 3, 0
        bad = 0
        while time.monotonic() < end:
            n += 1
            bad |= f.command(0x2017, bytes(range(32)))[0] | f.command(0x2018)[0]
        s.append(bad)
        do(0x200C, b"\0\0")
        s.append(f.advertise(False)[0])
        do(0x0C1A, b"\0")
        return s


def join(blocks):  # [(from, to)]
    out = []
    for a in sorted(blocks):
        if out and out[-1][1] == a:
            out[-1][1] = a + BLOCK
        else:
            out.append([a, a + BLOCK])
    return [tuple(r) for r in out]


class Search:
    def __init__(s, chip, seconds, say=print):
        s.chip, s.seconds, s.say, s.runs = chip, seconds, say, 0

    def start(s):
        s.runs += 1
        return Firmware(s.chip)

    def snapshot(s, f):
        return {a: f.read(a, BLOCK) for a in s.blocks}

    def areas(s):
        s.blocks = []
        for a, b in AREAS:
            f = s.start()
            try:
                f.read(a, 16)
                f.read(b - 16, 16)
                s.blocks += range(a, b, BLOCK)
            except Dead as e:
                s.say(f"0x{a:x} to 0x{b:x} is left out: {e}")
        if not s.blocks:
            raise SystemExit("bt_ram.py: this firmware does not read its RAM, so the test cannot work")

    def look(s):
        """-> blocks that kept their contents while the firmware worked, those most likely free first"""
        shots, s.normal = [], None
        for boot in range(2):
            f = s.start()
            shots.append(s.snapshot(f))
            s.normal = f.work(s.seconds)
            s.heard = f.heard
            shots.append(s.snapshot(f))
        same = [a for a in s.blocks if shots[0][a] == shots[1][a] and shots[2][a] == shots[3][a]]
        # Contents that differ from one power-up to the next were never written by anybody
        fresh = [a for a in same if shots[0][a] != shots[2][a]]
        zero = [a for a in same if a not in fresh and not any(shots[0][a])]
        rest = [a for a in same if a not in fresh and a not in zero]
        s.say(f"{len(s.blocks)} KB: {len(s.blocks) - len(same)} change, {len(fresh)} never written, {len(zero)} zero, {len(rest)} constant")
        return [fresh, zero, rest]

    def keeps(s, blocks, work=None):
        """Fills blocks and lets the firmware work. -> the blocks that kept it, or None if the firmware failed"""
        f = s.start()
        try:
            for a in blocks:
                f.write(a, pattern(a, BLOCK))
            if f.work(s.seconds) != s.normal or s.heard and not f.heard:
                return None
            if work:
                work(f)
            return [a for a in blocks if f.read(a, BLOCK) == pattern(a, BLOCK)]
        except Dead:
            return None

    def free(s, blocks, smallest):
        """Halves what breaks the firmware until the good parts are found"""
        if not blocks:
            return []
        good = s.keeps(blocks)
        s.say(f"  {len(blocks)} KB from 0x{blocks[0]:x}: " + ("breaks the firmware" if good is None else f"{len(good)} KB free"))
        if good is not None:
            return good
        if len(blocks) <= smallest:
            return []
        half = len(blocks) // 2
        return s.free(blocks[:half], smallest) + s.free(blocks[half:], smallest)


def connect_from_here(name):  # in the background; silently nothing without bleak
    try:
        import bleak
    except ImportError:
        print(f'bleak is not installed: connect a phone to "{name}" now (nRF Connect or LightBlue)')
        return

    async def go():
        for _ in range(3):
            d = await bleak.BleakScanner.find_device_by_name(name, timeout=10)
            if d:
                async with bleak.BleakClient(d):
                    await asyncio.sleep(5)

    def run():
        try:
            asyncio.run(go())
        except Exception as e:
            print("PC:", type(e).__name__, e)

    threading.Thread(target=run, daemon=True).start()


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("port")
    p.add_argument("--report", default="bt_ram.json")
    p.add_argument("--seconds", type=float, default=10, help="how long the firmware has to work each time")
    p.add_argument("--connect", type=float, default=0, help="seconds to wait for connections at the end")
    a = p.parse_args()
    sys.path.insert(0, str(ROOT / "python"))
    from cyw import Chip

    chip, links = Chip(a.port), [0, 0]

    def connections(f):
        connect_from_here(NAME.decode())
        end, was = time.monotonic() + a.connect, -1
        f.advertise(True)
        while time.monotonic() < end:
            f.pump()
            if f.ended != was and f.ended:
                f.advertise(True)  # it stops with each connection
            was = f.ended
        links[:] = f.links, f.packets
        f.advertise(False)

    s = Search(chip, a.seconds)
    try:
        s.areas()
        found = []
        for name, blocks, smallest in zip(("never written", "zero", "constant"), s.look(), (1, 1, 8)):
            print(f"{name}:")
            found += s.free(blocks, smallest)
        print("all of them together:")
        found = s.free(sorted(found), 1)
        final = s.keeps(found, connections if a.connect else None) if found else []
    finally:
        chip.down()
    ranges = join(final or [])
    total = sum(b - x for x, b in ranges)
    for x, b in ranges:
        print(f"  0x{x:x} to 0x{b:x}: {(b - x) // 1024} KB")
    if final is None:
        print("The firmware FAILED in the last run, so nothing can be said to be free.")
    if a.connect:
        print(f"{links[0]} connections, {links[1]} packets" + ("" if links[0] else ": NOT TESTED with a connection"))
    else:
        print("Without --connect: the memory for connections may be missing here.")
    largest = max((b - x for x, b in ranges), default=0)
    print(f"{total // 1024} KB free, the largest piece {largest // 1024} KB, {s.runs} starts.")
    print(f"BTstack needs about {NEED // 1024} KB: " + ("possible" if total >= NEED else "not enough"))
    report = {
        "free": [[f"0x{x:x}", f"0x{b:x}"] for x, b in ranges],
        "free_bytes": total,
        "largest_bytes": largest,
        "last_run_ok": final is not None,
        "connections": links[0],
        "starts": s.runs,
        "seconds": a.seconds,
    }
    pathlib.Path(a.report).write_text(json.dumps(report, indent=1) + "\n")


if __name__ == "__main__":
    main()
