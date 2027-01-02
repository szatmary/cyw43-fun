"""Run without a board: python tests/offline.py. Needs GCC and arm-none-eabi-gcc."""

import json
import os
from pathlib import Path
import random
import re
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "python"), str(ROOT / "tools"), str(ROOT / "tests")]
import chip_build
import pack
import rom_dump
import rom_gain
import thumb_lzma
import unpackers
with patch.dict(sys.modules, serial=Mock()):
    from cyw import Chip, Program, CywError, ERR


class FakeChip(Chip):
    """A chip with a ROM, its patches and the batches of the monitor"""

    def __init__(self, rom, chip_id=0x1595A9AF, hole=None):
        self.rom_bytes, self.chip_id, self.hole = rom, chip_id, hole
        self.regs = {self.addr("SOCSRAM_PATCH_CONTROL"): 0x80000003, 0xE000ED00: 0x412FC230}

    def r32(self, a):
        return self.chip_id if a == "CC_CHIP_ID" else None

    def rom_hash(self):
        return 0x09A90C09

    def ops(self, l):
        assert len(l) <= 1024
        self.faults, out = 0, []
        for op, a, v in l:
            a = self.addr(a)
            if op == 1:
                self.regs[a] = v
            elif a in self.regs:
                v = self.regs[a]
            elif self.hole and a >= self.hole:
                self.faults += 1
                v = 0xDEADDEAD
            else:
                patched = self.regs[self.addr("SOCSRAM_PATCH_CONTROL")] >> 31
                i = a - rom_dump.START
                v = 0 if patched else int.from_bytes(self.rom_bytes[i : i + 4], "little")
            out.append(v)
        return out


class Rom(unittest.TestCase):
    ROM = random.Random(1).randbytes(rom_dump.SIZE)

    def read(self, *a, **k):
        with patch.dict(sys.modules, serial=Mock()):
            return rom_dump.read_rom(FakeChip(*a, **k))

    def test_read(self):
        report, rom = self.read(self.ROM)
        self.assertEqual(rom, self.ROM)  # without the patches
        self.assertEqual((report["chip"], report["revision"], len(report["crc32"])), (43439, 5, 160))
        self.assertNotIn(None, report["crc32"])

    def test_nothing_answers(self):
        report, rom = self.read(self.ROM, hole=0x89F004)
        self.assertEqual(report["crc32"].count(None), 1)
        self.assertIsNone(report["crc32"][-1])
        self.assertEqual(rom[:-4096], self.ROM[:-4096])

    def test_unsteady(self):
        c = FakeChip(self.ROM)
        with patch.dict(sys.modules, serial=Mock()), patch.object(rom_dump, "read_block", side_effect=[b"a", b"b"]):
            with self.assertRaises(SystemExit):
                rom_dump.read_rom(c)

    def test_compare(self):
        other = bytearray(self.ROM)
        for i in 0x1000, 0x2FFF, 0x9FFFF:
            other[i] ^= 1
        a, b = self.read(self.ROM)[0], self.read(bytes(other))[0]
        self.assertEqual(rom_dump.differences(a, a), [])
        self.assertEqual(rom_dump.differences(a, b), [(0x801000, 0x803000), (0x89F000, 0x8A0000)])

    def test_command(self):
        tool = [sys.executable, str(ROOT / "tools/rom_dump.py")]
        with tempfile.TemporaryDirectory() as t:
            other = bytes([self.ROM[0] ^ 1]) + self.ROM[1:]
            for name, rom in ("a", self.ROM), ("b", self.ROM), ("c", other):
                (Path(t) / name).write_text(json.dumps(self.read(rom)[0]))
            run = lambda *a: subprocess.run([*tool, *a], cwd=t, capture_output=True, text=True)
            self.assertEqual(run("compare", "a", "b").returncode, 0)
            r = run("compare", "a", "b", "c")
            self.assertEqual(r.returncode, 1)
            self.assertIn("0x800000 to 0x800fff", r.stdout)
            self.assertIn("revision alone", r.stdout)
            r = run("read", "no port", "r.json", "--dump", str(ROOT / "rom.bin"))
            self.assertEqual(r.returncode, 2)
            self.assertIn("outside of this repository", r.stderr)


class RomGain(unittest.TestCase):
    def test_calls_from_rom(self):
        # a call of 0x800100 from RAM and one from the ROM look the same after the filter
        def bl(at, to):
            d = (to - at - 4) // 2 & 0xFFFFFF
            s = d >> 23
            return struct.pack("<HH", 0xF000 | s << 10 | d >> 11 & 0x3FF,
                               0xD000 | (1 ^ d >> 22 & 1 ^ s) << 13 | (1 ^ d >> 21 & 1 ^ s) << 11 | d & 0x7FF)

        self.assertEqual(pack.filter_code(bl(0, 0x800100), True), pack.filter_code(bl(0x800000, 0x800100), True, base=0x800000))
        code = bytes(6) + bl(0x800006, 0x100)
        self.assertEqual(pack.filter_code(pack.filter_code(code, True, base=0x800000), False, base=0x800000), code)

    def test_gain(self):
        firmware = like_code(20000)
        copied = bytes(2000) + firmware[4000:14000] + bytes(500)
        noise = random.Random(2).randbytes(12500)
        sizes = {n: rom_gain.measure(firmware, r) for n, r in (("copied", copied), ("noise", noise))}
        now = sizes["copied"]["now"]  # with the one setting of the encoder that rom_gain.py compares with
        self.assertEqual(sizes["noise"]["now"], now)
        self.assertLess(abs(now - len(pack.pack(firmware))), now * 0.02)
        if "rom" not in sizes["copied"]:
            self.skipTest("no liblzma")
        self.assertLess(sizes["copied"]["rom"], now * 0.7)
        self.assertGreater(sizes["noise"]["rom"], now * 0.98)


class BtRam(unittest.TestCase):
    """tests/bt_ram.py against a firmware that is known to use certain blocks"""

    class Chip:
        CHANGES, STATIC, LATE = 0x200000, 0x204000, 0x210400  # LATE: written only while it works, otherwise zero
        ZERO = 0x208000  # zero, but it must stay so

        def up(c):
            c.ram, c.answers, c.connected = {}, [], 0
            random_bytes = random.Random(random.random()).randbytes
            for a in range(0xD8000, 0xE0000, 1024):
                c.ram[a] = bytearray(random_bytes(1024))
            for a in range(0x200000, 0x220000, 1024):
                c.ram[a] = bytearray(1024)
            c.ram[c.STATIC][:] = b"code" * 256

        def bt_firmware(c):
            pass

        def down(c):
            pass

        def hci_recv(c):
            out, c.answers = c.answers, []
            return out + [(4, bytes([0x3E, 2, 2, 0]))]

        def hci_send(c, kind, d):
            if c.ram[c.STATIC] != b"code" * 256 or any(c.ram[c.ZERO]):
                return
            op, n = struct.unpack_from("<HB", d)
            d, out = d[3:], b"\0"
            assert len(d) == n
            if op == 0xFC4D:
                a, k = struct.unpack("<IB", d)
                if a & ~1023 not in c.ram:
                    return
                both = c.ram[a & ~1023] + c.ram.get((a & ~1023) + 1024, b"")
                out += both[a & 1023 :][:k]
            elif op == 0xFC4C:
                (a,) = struct.unpack_from("<I", d)
                c.ram[a & ~1023][a & 1023 : (a & 1023) + n - 4] = d[4:]
            else:
                c.ram[c.CHANGES][5] = (c.ram[c.CHANGES][5] + 1) % 251
                if op == 0x200A:
                    c.ram[c.LATE][7] = 0
            c.answers.append((4, bytes([0x0E, 3 + len(out), 1, op & 255, op >> 8]) + out))

    def test_search(self):
        import bt_ram

        bt_ram.Firmware.WAIT = 0.02
        sys.modules["cyw"] = Mock(CywError=CywError)
        self.addCleanup(sys.modules.pop, "cyw")
        said = []
        s = bt_ram.Search(self.Chip(), 0.01, said.append)
        s.areas()
        self.assertIn("left out", said[0])  # 0xd0000 does not answer here
        found = []
        for blocks, smallest in zip(s.look(), (1, 1, 8)):
            found += s.free(blocks, smallest)
        c = self.Chip
        used = {c.CHANGES, c.STATIC, c.LATE, c.ZERO}
        self.assertEqual(set(s.blocks) - set(found), used)
        self.assertEqual(s.keeps(sorted(found)), sorted(found))
        self.assertEqual(bt_ram.join([0, 1024, 4096]), [(0, 2048), (4096, 5120)])


class Monitor(unittest.TestCase):
    def setUp(self):
        self.c = Chip.__new__(Chip)
        self.c.write = Mock()
        self.c.w32 = Mock()

    def test_monitor_gone(self):
        self.c._prog = object()
        self.c._ops = 0x5400
        for f in (self.c.phy, self.c.rom):
            with self.assertRaisesRegex(CywError, "monitor"):
                f(1)
        self.c.write.assert_not_called()

    def test_error_texts(self):
        codes = re.findall(r"CYW_E_\w+ = -(\d+)", (ROOT / "include/cyw/error.h").read_text())
        self.assertEqual(list(map(int, codes)), list(range(1, len(ERR))))

    def test_bad_queue(self):
        p = Program(self.c, None, False)
        p.queues = {"jobs": (0x400, 4, 3)}
        for indices in [(4, 0), (0, 4)]:
            self.c.read = Mock(side_effect=[struct.pack("<II", *indices)])
            with self.assertRaisesRegex(CywError, "queue"):
                p.pop("jobs")
        self.c.w32.assert_not_called()

    def test_hci_ring(self):
        c = self.c
        c._hci = 0
        c._kick = Mock()
        c.r32 = Mock(side_effect=[4092, 0])
        with self.assertRaisesRegex(CywError, ERR[9]):
            c.hci_send(2, bytes(4089))
        with patch("time.monotonic", side_effect=[0, 1]):
            with self.assertRaisesRegex(CywError, ERR[8]):
                c.hci_send(2, b"x")
        c.write.assert_not_called()
        c.w32.assert_not_called()
        c._kick.assert_not_called()
        c.r32 = Mock(side_effect=[4092, 0, 8])  # room after the firmware consumes a packet
        c.hci_send(2, b"x")
        self.assertEqual([x.args for x in c.write.call_args_list],
                         [(4092, bytes([1, 0, 0, 2])), (0, b"x\0\0\0")])
        c.w32.assert_called_once_with(0x2000, 4)
        c._kick.assert_called_once()

    def test_ble_duplicates(self):
        # Same address, then an extra byte, then a different header with the same data.
        for packet, kind in [
            ("000102030405000038d65e", 2),
            ("000102030405060048eeee", 2),
            ("000102030405060058b687", 4),
        ]:
            words = struct.unpack("<11I", bytes.fromhex(packet).ljust(44, b"\0"))
            self.c.r32 = Mock(side_effect=words * 2)
            self.assertEqual(self.c.bt_adv_recv()[0], kind)
            self.assertIsNone(self.c.bt_adv_recv())


class Board:
    """The primitives of Chip on a memory of words. Notes every access, answers like the chip."""

    BT, BOX, HCI = 0x19000000, 0x7FFC0, 0x70000

    def __init__(self):
        self.c = c = Chip.__new__(Chip)
        self.mem, self.trace = {}, []
        c.r32 = c.r16 = self.r32
        c.w32 = c.w16 = self.w32
        c.read, c.write, c.call = self.read, self.write, self.call
        c._ops, c._air_seq = 0x5400, 5
        c.up = None

    def note(self, *what):
        self.trace.append(" ".join(w if isinstance(w, str) else hex(w) for w in what))

    def r32(self, a):
        a = Chip.addr(a)
        self.note("r", a)
        if a == self.BOX:  # the loader waits, then the program lives
            go = self.mem.get(a) == 0xC43B7001
            return 0xC43A11FE if go else 0xC43B7000 if self.mem.get(self.BT + 0x204164) else 0
        if a == self.BOX + 24:
            return self.mem.get(self.BOX + 20, 0)
        if a == 0x18000C7C:
            return 1 << 24
        return self.mem.get(a, 0)

    def w32(self, a, v):
        a = Chip.addr(a)
        self.note("w", a, v)
        self.mem[a] = v
        if a == self.HCI + 0x2000:  # a command went in: its answer comes out
            op = self.mem[self.HCI + self.sent + 4] & 0xFFFF
            at = self.mem.get(self.HCI + 0x2008, 0)
            self.mem[self.HCI + 0x1000 + at] = 6 | 4 << 24
            self.mem[self.HCI + 0x1004 + at] = 0x0E | 4 << 8 | 1 << 16 | (op & 0xFF) << 24
            self.mem[self.HCI + 0x1008 + at] = op >> 8
            self.mem[self.HCI + 0x2008] = (at + 12) % 0x1000
            self.sent = v
            if op in (0x201D, 0x201E):
                self.mem[self.BT + 0x318B70] = 0x71764129

    sent = 0

    def read(self, a, n):
        self.note("read", a, n)
        return b"".join(struct.pack("<I", self.mem.get(a + i, 0)) for i in range(0, n, 4))[:n]

    def write(self, a, d):
        self.note("write", a, len(d), *([bytes(d).hex()] if len(d) <= 20 else []))
        d = bytes(d) + bytes(-len(d) % 4)
        for i in range(0, len(d), 4):
            self.mem[a + i] = struct.unpack_from("<I", d, i)[0]

    def call(self, *a, timeout=1.0):
        self.note("call", *a)
        return 0

    def heard(self, d):
        d = bytes(d) + bytes(-len(d) % 4)
        for i in range(0, len(d), 4):
            self.mem[self.BT + 0x370A00 + i] = struct.unpack_from("<I", d, i)[0]


class Trace(unittest.TestCase):
    """Every address and value that cyw.py sends for Bluetooth, the log and the radio. The names
    come from regs/registers.csv and include/cyw/box.h; tests/cyw_trace.txt has the numbers.
    After a wanted change: CYW_TRACE=write python tests/offline.py Trace"""

    def test_trace(self):
        out = []

        def part(name):
            b = Board()
            out.append("# " + name)
            out.append(b.trace)
            return b, b.c

        b, c = part("program on the Bluetooth CPU")
        p = c.bt_load(bytes(40))
        c.bt_call(0x200101, 1, 2, 3, 4)
        c.bt_set_mhz(96)
        c.bt_box()
        p.log()
        Program(c, None, False).log()

        b, c = part("Bluetooth firmware")
        with tempfile.TemporaryDirectory() as t:
            fw = bytes([1, 65, 0, 2, 0, 0, 4, 0x00, 0x20, 8, 0, 0, 0, *range(8),
                        4, 0x41, 0x64, 0, 1, 0, 0x20, 0, 0, 0, 0, 1])
            (Path(t) / "fw.h").write_text("x[] = {%s};" % ",".join("0x%02x" % v for v in fw))
            c.bt_firmware(Path(t) / "fw.h", b.HCI)
        c.hci_send(2, b"abcde")
        c.hci(0x1001)
        c.bt_air_whiten = True
        c.bt_air_send(2440, 0x12345678, b"hello")
        c.bt_air_send(2440, 0x12345678, b"again")
        d = bytes([3, 9, 1, 2, 3])
        b.heard(d + bytes(3) + Chip._air_crc(bytes([2, 5]) + d))
        c.bt_air_listen(2442, 0x12345678)
        self.assertIsNone(c.bt_air_recv())
        b.mem[b.BT + 0x318B98] = 5 << 8 | 2  # on the air right now
        self.assertEqual(c.bt_air_recv(), b"\1\2\3")
        c.bt_adv_send(2402, "c4:0d:f0:43:43:11", b"\2\1\6")
        c.bt_adv_listen(2426)
        b.heard(bytes.fromhex("000102030405000038d65e"))
        self.assertEqual(c.bt_adv_recv()[0], 2)
        c.bt_air_stop()

        b, c = part("monitor")
        c._prog = None
        c.iq_fix(3, -2)
        c.busy(-80, 2)

        text = "\n".join(l for x in out for l in ([x] if isinstance(x, str) else x)) + "\n"
        golden = ROOT / "tests/cyw_trace.txt"
        if os.environ.get("CYW_TRACE") == "write":
            golden.write_text(text)
        self.assertEqual(text.splitlines(), golden.read_text().splitlines())


class Build(unittest.TestCase):
    def test_generator(self):
        with tempfile.TemporaryDirectory() as t:
            src = Path(t) / "demo.c"
            text = '#include "cyw_chip.h"\nCYW_CALL(int, f, int e, int bits[1]) { *bits = e; return e; }\n'
            src.write_text(text)
            cmd = [sys.executable, ROOT / "tools/chip_build.py", "--c", src]
            r = subprocess.run(cmd, capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("--out", r.stderr)
            self.assertEqual(src.read_text(), text)
            out = Path(t) / "build"
            subprocess.run([*cmd, "--out", out], check=True)
            subprocess.run(["arm-none-eabi-gcc", "-Iinclude", "-fsyntax-only", "-Werror",
                            out / "demo.c"], cwd=ROOT, check=True)

    def test_moved_words(self):
        for moved in [], [0], [0, 1, 254, 255, 509, 510, 1100, 65535], [255], [765, 1020]:
            at, back = 0, []
            for step in chip_build.pack_moved(moved):
                at += step
                back += [at] * (step < 255)
            self.assertEqual(back, moved)

    def test_crash_report(self):
        with tempfile.TemporaryDirectory() as t:
            exe = Path(t) / "log"
            subprocess.run([
                "gcc", "-std=c11", "-Wall", "-Itests/mock", "-Iinclude", "-Ipico/bus", "tests/log.c", "pico/bus/cyw_log.c", "-o", exe,
            ], cwd=ROOT, check=True)
            self.assertEqual(
                subprocess.run([exe], capture_output=True, text=True, check=True).stdout,
                "[app] crashed at 0x102: division by zero, called from 0x200, 0x300\n"
                "[app] crashed outside of the program at 0x1000: status 0x10, in the call of 0x40\n",
            )

    def test_where(self):
        """The Pico prints addresses, tools/where.py makes source lines of them"""
        with tempfile.TemporaryDirectory() as t:
            lines = [[0, "start.c", 9, 1], [16, "a.c", 3, 1], [20, "a.c", 4, 0], [32, "a.c", 8, 1], [40, "b.h", 2, 0], [48, "", 0, 0]]
            (Path(t) / "x").mkdir()
            (Path(t) / "x/app.json").write_text(json.dumps({"lines": lines}))
            (Path(t) / "other.json").write_text("[]")
            text = (
                "[app] hello 0x10\n[app] crashed at 0x16: division by zero, called from 0x12, 0x24, 0x2, 0x2a, in the call of 0x10\n"
                "[app] crashed at 0x2: status 0x10, in the call of 0x20\n[no] crashed at 0x16: status 0x0\n"
                "[app] crashed outside of the program at 0x16: status 0x1, called from 0x32\n"
            )
            r = subprocess.run([sys.executable, ROOT / "tools/where.py", t], input=text, capture_output=True, text=True, check=True)
            self.assertEqual(
                r.stdout,
                "[app] hello 0x10\n[app] crashed at a.c:4: division by zero, called from a.c:8, b.h:2\n"
                "[app] crashed at start.c:9: status 0x10, in the call of a.c:8\n[no] crashed at 0x16: status 0x0\n"
                "[app] crashed outside of the program at 0x16: status 0x1, called from 0x32\n",
            )

    def test_host(self):
        with tempfile.TemporaryDirectory() as t:
            exe = Path(t) / ("host.exe" if os.name == "nt" else "host")
            subprocess.run([
                "gcc", "-std=c11", "-O2", "-Wall", "-Itests/mock", "-Iinclude", "-Ipico/bus",
                "tests/host.c", "pico/bus/cyw_program.c", "pico/bus/cyw_hci.c", "pico/bus/cyw_bt_air.c",
                "-o", exe,
            ], cwd=ROOT, check=True)
            subprocess.run([exe], check=True)

    def test_div64(self):
        """The division of 64 bits that the chip uses in place of the compiler's"""
        with tempfile.TemporaryDirectory() as t:
            exe = Path(t) / ("div64.exe" if os.name == "nt" else "div64")
            subprocess.run(["gcc", "-std=c11", "-O2", "-Wall", "-Werror", "firmware/base/div64.c", "tests/base/div64.c", "-o", exe],
                           cwd=ROOT, check=True)
            subprocess.run([exe], check=True)

    def test_store(self):
        """The store in the flash of the Pico with a power cut at every byte of a write, and HomeKit and the keys of Bluetooth on it"""
        with tempfile.TemporaryDirectory() as t:
            exe = Path(t) / "store"
            flags = "-std=gnu11 -g -O1 -Wall -Wextra -Werror -Wno-unused-parameter -Wno-sign-compare -fsanitize=address,undefined".split()
            folders = ["tests/store/mock", "tests/mock", "pico/store", "addons/homekit", "addons/bluetooth"]
            files = ["tests/store/flash.c", "pico/store/store.c", "addons/homekit/homekit_flash.c", "addons/bluetooth/keys.c"]
            subprocess.run(["cc", *flags, "-fno-sanitize-recover=all", *("-I" + f for f in folders), *files, "-o", exe], cwd=ROOT, check=True)
            subprocess.run([exe], check=True)


def like_code(size):
    """Bytes like a program: repeated parts, calls and noise"""
    r, out = random.Random(1), bytearray()
    while len(out) < size:
        kind = r.randrange(5)
        if kind == 0:
            out += r.randbytes(2 * r.randrange(1, 20))
        elif kind == 1:
            out += struct.pack("<HH", 0xF000 | r.randrange(0x800), 0xD000 | r.randrange(0x3000))
        elif kind == 2:
            out += struct.pack("<H", 0x4600 | r.randrange(256)) * r.randrange(1, 200)
        elif kind == 3:  # loads of literals
            out += struct.pack("<H", 0x4800 | r.randrange(0x800) & (0x70F if r.randrange(4) else 0x7FF)) * r.randrange(1, 4)
        elif out:
            i = r.randrange(len(out))
            out += out[i : i + r.randrange(2, 300)]
    return bytes(out[:size])


def long_branches(count):
    """Code whose long conditional branches go to few places, with noise between them: packs better if they are absolute"""
    r, out = random.Random(2), bytearray()
    for _ in range(count):
        out += struct.pack("<2H", 0x4600 | r.randrange(256), 0x2000 | r.randrange(0x800))
        d = (r.choice((0x1000, 0x1800, 0x2040)) - (len(out) + 4)) >> 1 & 0xFFFFF  # bne.w to there
        out += struct.pack("<2H", 0xF040 | (d >> 19) << 10 | d >> 11 & 0x3F, 0x8000 | (d >> 17 & 1) << 13 | (d >> 18 & 1) << 11 | d & 0x7FF)
    return bytes(out)


class Unpack(unittest.TestCase):
    def images(self):
        """With rounds of damage. The whole Wi-Fi firmwares too if there is a pico-sdk"""
        yield like_code(30001), 1000
        yield long_branches(1500), 100
        if "PICO_SDK_PATH" in os.environ:
            for f in Path(os.environ["PICO_SDK_PATH"]).glob("lib/cyw43-driver/firmware/w*43439A0_7_95_49_00_combined.h"):
                text = f.read_text()
                length = int(re.search(r"#define CYW43_WIFI_FW_LEN \((\d+)\)", text)[1])
                data = re.findall(r"0x([0-9a-fA-F]{2})\b", text.split("};")[0])[:length]
                yield bytes.fromhex("".join(data)), 20

    def test_unpack(self):
        with tempfile.TemporaryDirectory() as t:
            exe, file = unpackers.build(t), Path(t) / "image"
            for data, rounds in self.images():
                packed = pack.pack(data)
                self.assertEqual(packed, pack.pack(data))
                pack.keep(file, packed, data)
                unpackers.chip(exe, file, rounds)

    def test_unpack_on_pico(self):
        with tempfile.TemporaryDirectory() as t:
            exe, file = unpackers.build(t), Path(t) / "image"
            small = [(like_code(n), 20) for n in (4, 8, 252, 256, 260, 512, 516, 4096, 4100, 8192)]
            # instructions of 32 bits over every border of the parts, and a literal over one
            small.append((struct.pack("<H", 0xBF00) + struct.pack("<2H", 0xF000, 0xF87E) * 200 + bytes(2), 20))
            small.append((struct.pack("<H", 0xBF00) * 125 + struct.pack("<H", 0x4801) + struct.pack("<2H", 0xF000, 0xF87E) * 9, 20))
            for data, rounds in [*small, *self.images()]:
                data += bytes(-len(data) % 4)
                pack.keep(file, pack.pack(data, pack.WINDOW), data + b"\x01\0\x07\0")
                unpackers.pico(exe, file, rounds, 4)

    def test_smallest(self):
        """pack() takes the smallest of all settings, and searches once for each image"""
        data = like_code(3000)
        with tempfile.TemporaryDirectory() as t, patch.object(pack, "CACHE", Path(t) / "cache"):
            for window in (pack.FAR, pack.WINDOW):
                packed = pack.pack(data, window)
                tries = []
                for flags in (0, pack.CONDITIONAL):
                    code = pack.filter_code(data, True, flags)
                    stream = min((pack.encode(code, window, s) for s in pack.SETTINGS), key=len)
                    tries.append(bytes([flags]) + thumb_lzma.recode(stream, len(code))[1:])
                self.assertEqual(packed, min(tries, key=len))
                with patch.object(pack, "search", side_effect=AssertionError("searched again")):
                    self.assertEqual(pack.pack(data, window), packed)
            self.assertEqual(len(list(pack.CACHE.iterdir())), 4)  # for each window and filter
            next(pack.CACHE.iterdir()).write_text("MF_BT2 1000 4\n")  # no setting that is searched
            with self.assertRaises(SystemExit):
                pack.pack(data, pack.FAR), pack.pack(data, pack.WINDOW)

    def test_any_long_branch(self):
        """Branches with every bit of their distances, restored by the unpackers as tools/pack.py filtered them"""
        r = random.Random(3)
        data = b"".join(
            struct.pack("<2H", 0xF000 | r.randrange(0x800), r.choice((0x8000, 0x9000, 0xD000)) | r.randrange(0x3000) & 0x2FFF)
            for _ in range(2000)
        ) + b"\x01\0\x07\0"
        with tempfile.TemporaryDirectory() as t:
            exe, file = unpackers.build(t), Path(t) / "image"
            for flags in (0, pack.CONDITIONAL):
                code = pack.filter_code(data, True, flags)
                self.assertNotEqual(code, data)
                self.assertEqual(pack.filter_code(code, False, flags), data)
                stream = pack.encode(code, pack.WINDOW, pack.SETTINGS[0])
                pack.keep(file, bytes([flags]) + thumb_lzma.recode(stream, len(code))[1:], data)
                unpackers.chip(exe, file, 20)
                unpackers.pico(exe, file, 20, 4)

    def test_filter_chosen(self):
        """The first packed byte says which filter was the better one"""
        self.assertEqual(pack.pack(long_branches(1500))[0], pack.CONDITIONAL)
        self.assertEqual(pack.pack(struct.pack("<2H", 0x4601, 0x2003) * 3000)[0], 0)

    def test_who_unpacks(self):
        image, moved = like_code(40000), bytes([1, 6])
        packed, plain, who = chip_build.pack_image(image, moved, 100000)
        self.assertEqual((who, plain), ("chip", image + moved))
        packed, plain, who = chip_build.pack_image(image, moved, 45000)
        self.assertEqual((who, plain, len(packed) % 4), ("pico", image + moved, 0))
        self.assertIsNone(chip_build.pack_image(like_code(4000), moved, 4500))  # not worth it

    def test_literals(self):
        # two loads of literals in order, one of the first again, a BL that is a literal, one that is none
        code = struct.pack("<8H", 0x4801, 0x4902, 0x4A00, 0xBF00, 0xF000, 0xF87E, 0xF000, 0xF87C)
        a = struct.unpack("<8H", pack.filter_code(code, True))
        self.assertEqual(a[:4], (0x4801, 0x4900, 0x4AFE, 0xBF00))  # the third: two before the next unused one
        self.assertEqual(a[4:], struct.unpack("<8H", code)[4:])  # both words are literals
        self.assertEqual(pack.filter_code(pack.filter_code(code, True), False), code)

    def test_long_branches(self):
        # b.w to 0x100 at 0 and at 4, bne.w to 0x100 at 8 and at 12: the targets get the same, the last two only if asked for
        code = bytes.fromhex("00f07eb8 00f07cb8 40f07a80 40f07880")
        for conditional in (False, True):
            a = struct.unpack("<8H", pack.filter_code(code, True, conditional))
            self.assertEqual(a[:4], (0xF000, 0x9080, 0xF000, 0x9080))
            self.assertEqual(a[4:], (0xF040, 0x8080, 0xF040, 0x8080) if conditional else struct.unpack("<8H", code)[4:])
            self.assertEqual(pack.filter_code(bytes(struct.pack("<8H", *a)), False, conditional), code)

    def test_calls(self):
        # bl to 0x100 at 0 and at 4: after the filter both have the same target, its address / 2
        code = bytes.fromhex("00f07ef8 00f07cf8")
        a = struct.unpack("<4H", pack.filter_code(code, True))
        self.assertEqual(a, (0xF000, 0xD080, 0xF000, 0xD080))
        self.assertEqual(pack.filter_code(pack.filter_code(code, True), False), code)


if __name__ == "__main__":
    unittest.main()
