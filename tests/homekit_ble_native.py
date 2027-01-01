"""Tests of HomeKit on Bluetooth LE, modules/net/homekit/hk_ble.c, on a PC without a radio: python
tests/homekit_ble_native.py. Needs a C compiler with sanitizers and the Python package cryptography.

The engine is the program tests/homekit/program_ble.c. The controller, homekit_ble_controller.py, shares no code with it.
"""

from pathlib import Path
import random
import struct
import subprocess
import tempfile
import unittest

import homekit_native as tcp
from homekit_ble_controller import (
    CONFIGURE, EXECUTE_WRITE, INVALID, NOT_SECURED, READ, TIMED_WRITE, UNSUPPORTED, VALUE, WRITE,
    WRONG_NUMBER, Link, Status, broadcast, parse_air, regular, resume, session_of,
)  # fmt: skip
from homekit_controller import Controller, Refused, add_pairing, list_pairings, remove_pairing, tlv

ROOT = Path(__file__).resolve().parents[1]
CODE = "482-17-593"
LAMP, LEVEL, HUE, TEMPERATURE, LOCK, LOCK_TARGET, PRESS, MIREDS = range(8)  # accessory.h
ON, BRIGHTNESS, HUE_TYPE, TEMPERATURE_NOW = (0x43, 0x25), (0x43, 0x08), (0x43, 0x13), (0x8A, 0x11)
TARGET, IDENTIFY, NAME = (0x45, 0x1E), (0x3E, 0x14), (0x3E, 0x23)
STORE_BLE = 2 + 2 + 32 + 6 + 64 + 2  # hk_ble_store_t at the end of hk_store_t, which is a multiple of 4
build = Path()


def setUpModule():
    global build
    folder = tempfile.TemporaryDirectory()
    unittest.addModuleCleanup(folder.cleanup)
    build = Path(folder.name)
    homekit, crypto = ROOT / "modules/net/homekit", ROOT / "modules/net/crypto"
    flags = "-DHK_BLE=1 -g -O1 -Wall -Wextra -Werror -Wno-unused-parameter -Wno-sign-compare".split()
    flags += ["-fsanitize=address,undefined", "-fno-sanitize-recover=all"]
    flags += [f"-I{p}" for p in (homekit, ROOT / "tests/homekit", crypto, ROOT / "tests/mock")]
    names = "hk_ble hk_ble_air hk_bytes hk_keys hk_pair hk_resume hk_srp hk_values homekit_table".split()
    files = [*(homekit / f"{n}.c" for n in names), *crypto.glob("crypto_*.c"), crypto / "monocypher-ed25519.c"]
    files += [crypto / "sha256.c", ROOT / "tests/sha256_blocks.c", ROOT / "tests/homekit/program_ble.c", ROOT / "tests/homekit/store.c"]
    subprocess.run(["cc", *flags, *files, "-o", build / "program"], check=True)


class Denied(Exception):
    """An error of GATT."""


class Program:
    def __init__(self, store):
        self.errors = tempfile.TemporaryFile()
        pipe = subprocess.PIPE
        self.process = subprocess.Popen([build / "program", store], stdin=pipe, stdout=pipe, stderr=self.errors, text=True)
        self.heard, self.numbers, self.place = [], {}, {}
        service = None
        for item in self.ask("table").split(",")[:-1]:
            kind, number, iid = item.split()
            if kind == "s":
                service = int(number, 16), int(iid)
            else:
                self.numbers[service[0], int(number, 16)] = service[1], int(iid)
                self.place[int(iid)] = len(self.place)

    def ask(self, text):
        self.process.stdin.write(text + "\n")
        self.process.stdin.flush()
        answer, *heard = self.process.stdout.readline().strip().split("|")
        self.heard += heard
        return answer

    def take(self):
        heard, self.heard = self.heard, []
        return heard

    def write(self, iid, data):
        if self.ask(f"write {self.place[iid]} {data.hex()}") != "ok":
            raise Denied

    def read(self, iid, size=512):
        answer = self.ask(f"read {self.place[iid]} {size}")
        if answer == "refused":
            raise Denied
        return bytes.fromhex(answer)

    def air(self):
        interval, data, *response = self.ask("air").split(" ")
        return int(interval), bytes.fromhex(data), bytes.fromhex("".join(response))

    def event(self):
        place = int(self.ask("event"))
        return None if place < 0 else next(iid for iid, p in self.place.items() if p == place)

    def stop(self):
        alive = self.process.poll() is None
        self.process.kill()
        self.process.wait()
        self.process.stdin.close()
        self.process.stdout.close()
        self.errors.seek(0)
        text = self.errors.read().decode()
        self.errors.close()
        assert alive and not text, text


class Case(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.store = Path(folder.name) / "store"
        self.p = Program(self.store)
        self.addCleanup(lambda: self.p.stop())

    def restart(self, change=lambda store: store):
        self.p.stop()
        self.store.write_bytes(change(self.store.read_bytes()))
        self.p = Program(self.store)

    def state(self):
        return regular(self.p.air()[1])["state"]

    def iid(self, name):
        return self.p.numbers[name][1]

    def connect(self, part=512):
        self.p.ask("link 0")
        self.p.ask("link 1")
        return Link(self.p, self.p.numbers, part)

    def paired(self, part=512):
        owner, c = Controller(), self.connect(part)
        owner.pair(c, CODE)
        self.assertEqual(self.p.take(), ["paired 1"])
        owner.verify(c)
        return owner, c

    def status(self, status, call, *arguments):
        with self.assertRaises(Status) as e:
            call(*arguments)
        self.assertEqual(e.exception.args, (status,))

    def refused(self, error, call, *arguments):
        with self.assertRaises(Refused) as e:
            call(*arguments)
        self.assertEqual(e.exception.args, (error,))

    def changed(self, number, value):
        self.assertEqual(self.p.ask(f"set {number} {value}"), "1")


class Pairings(Case):
    def test_pair_and_verify(self):
        for part in 512, 100, 40:
            with self.subTest(part=part):
                owner, c = self.paired(part)
                self.assertEqual(c.read(self.iid(NAME)), b"Test lamp")
                remove_pairing(c, owner.name)
                self.assertEqual(self.p.take(), ["paired 0"])

    def test_kept_after_restart(self):
        owner, c = self.paired()
        self.restart()
        c = self.connect()
        self.refused(6, owner.setup_start, c)
        owner.verify(c)
        c.read(self.iid(ON))

    def test_wrong_code(self):
        c = self.connect()
        self.refused(2, Controller().pair, c, "482-17-594")
        Controller().pair(c, CODE)

    def test_wrong_proofs(self):
        owner, c = self.paired()
        thief = Controller(owner.name)
        thief.accessory, thief.accessory_key = owner.accessory, owner.accessory_key
        self.refused(2, thief.verify, self.connect())
        self.refused(2, owner.verify, self.connect(), True)

    def test_sixteen(self):
        owner, c = self.paired()
        others = [Controller(f"{i:036}".encode()) for i in range(15)]
        for o in others:
            o.accessory, o.accessory_key = owner.accessory, owner.accessory_key
            add_pairing(c, o)
        self.assertEqual(set(list_pairings(c)), {owner.name, *(o.name for o in others)})
        self.refused(4, add_pairing, c, Controller(b"one more"))
        remove_pairing(c, others[3].name)
        self.refused(2, others[3].verify, self.connect())
        c = self.connect()
        others[4].verify(c)
        self.refused(2, list_pairings, c)

    def test_removed_phone_has_to_go(self):
        owner, c = self.paired()
        remove_pairing(c, owner.name)
        with self.assertRaises(Denied):
            c.read(self.iid(ON))
        self.p.ask("skip 250")
        self.assertEqual(self.p.take(), ["paired 0", "gone"])

    def test_pairing_again_ends_the_session(self):
        owner, c = self.paired()
        owner.verify(c)
        c.read(self.iid(ON))

    def test_steps_need_their_reply(self):
        c = self.connect()
        body = tlv((VALUE, tlv((0, 0), (6, 1))))
        self.status(INVALID, c.ask, WRITE, self.iid((0x55, 0x4C)), body)


class Storage(Case):
    """The phone, the engine and the flash have to agree on the pairings, also when saving fails."""

    def agree(self):
        """What the phones see is in the flash, if not now then at the next attempt."""
        self.p.ask("skip 10000")
        for _ in range(3):
            self.p.ask("air")
        self.assertEqual(self.p.ask("same"), "1")

    def test_pair_setup(self):
        for how in "fail 1", "bad", "waits":
            with self.subTest(how):
                owner, c = Controller(), self.connect()
                self.p.ask("store " + how)
                self.refused(1, owner.pair, c, CODE)
                self.assertEqual(self.p.take(), [])
                self.assertEqual(regular(self.p.air()[1])["unpaired"], 1)
                self.p.ask("store good")
                self.agree()
                self.restart()
                self.assertEqual(regular(self.p.air()[1])["unpaired"], 1)
                self.assertNotIn(owner.public, self.store.read_bytes())
        self.paired()

    def test_add_and_remove(self):
        owner, c = self.paired()
        guest, other = Controller(b"guest"), Controller(b"other")
        add_pairing(c, guest)
        for how in "fail 1", "bad", "waits":
            for call, argument in (add_pairing, other), (remove_pairing, guest.name), (remove_pairing, owner.name):
                with self.subTest(how, call=call.__name__):
                    before = list_pairings(c)
                    self.p.ask("store " + how)
                    self.refused(1, call, c, argument)
                    self.assertEqual(list_pairings(c), before)
                    self.p.ask("store good")
                    self.assertEqual(list_pairings(c), before)
                    self.agree()
                    self.restart()
                    c = self.connect()
                    owner.verify(c)
                    self.assertEqual(list_pairings(c), before)
        self.assertEqual(self.p.take(), [])

    def test_resume_after_failed_removal(self):
        owner, c = self.paired()
        self.p.ask("store fail 1")
        self.refused(1, remove_pairing, c, owner.name)
        session, shared = session_of(c.shared), c.shared
        c = self.connect()
        resume(c, shared, session)
        self.assertEqual(c.read(self.iid(ON)), b"\0")


class Transports(Case):
    def test_other_program_has_the_same_pairings(self):
        tcp.setUpModule()
        owner, _ = self.paired()
        state = self.state()
        self.p.stop()
        other = tcp.Program(self.store)
        try:
            c = tcp.Connection(other.port)
            owner.verify(c)
            guest = Controller(b"guest")
            add_pairing(c, guest)
            c.close()
        finally:
            other.stop()
            self.p = Program(self.store)
        c = self.connect()
        owner.verify(c)
        self.assertEqual(set(list_pairings(c)), {owner.name, guest.name})
        self.assertGreaterEqual(self.state(), state)


class Resumes(Case):
    def test_resume(self):
        owner, c = self.paired()
        session, shared = session_of(c.shared), c.shared
        for _ in range(3):
            c = self.connect()
            session = resume(c, shared, session)
            shared = c.shared
            self.assertEqual(c.read(self.iid(ON)), b"\0")

    def test_only_once(self):
        owner, c = self.paired()
        session, shared = session_of(c.shared), c.shared
        resume(self.connect(), shared, session)
        with self.assertRaises(KeyError):  # the answer is that of pair-verify
            resume(self.connect(), shared, session)

    def test_wrong_secret(self):
        owner, c = self.paired()
        session = session_of(c.shared)
        self.refused(2, resume, self.connect(), bytes(32), session)
        c = self.connect()
        owner.verify(c)

    def test_not_after_removal(self):
        owner, c = self.paired()
        other = Controller(b"other")
        other.accessory, other.accessory_key = owner.accessory, owner.accessory_key
        add_pairing(c, other)
        theirs = self.connect()
        other.verify(theirs)
        c = self.connect()
        owner.verify(c)
        remove_pairing(c, other.name)
        with self.assertRaises(KeyError):
            resume(self.connect(), theirs.shared, session_of(theirs.shared))

    def test_oldest_goes(self):
        owner, c = self.paired()
        first = c.shared
        for _ in range(8):
            last = self.connect()
            owner.verify(last)
        with self.assertRaises(KeyError):
            resume(self.connect(), first, session_of(first))
        resume(self.connect(), last.shared, session_of(last.shared))


class Values(Case):
    def test_all_formats(self):
        _, c = self.paired()
        for name, value, heard in (
            (ON, b"\1", f"written {LAMP} 1"),
            (BRIGHTNESS, struct.pack("<i", 77), f"written {LEVEL} 77"),
            (HUE_TYPE, struct.pack("<f", 120.5), f"written {HUE} 120.5"),
            ((0x43, 0xCE), struct.pack("<I", 300), f"written {MIREDS} 300"),
        ):
            c.write(self.iid(name), value)
            self.assertEqual(self.p.take(), [heard])
            self.assertEqual(c.read(self.iid(name)), value)
        self.changed(TEMPERATURE, 21.5)
        self.assertEqual(c.read(self.iid(TEMPERATURE_NOW)), struct.pack("<f", 21.5))

    def test_with_reply(self):
        _, c = self.paired()
        self.assertEqual(c.ask(WRITE, self.iid(ON), tlv((VALUE, b"\1"), (9, 1))), tlv((VALUE, b"\1")))

    def test_wrong_values(self):
        _, c = self.paired()
        for name, value in (ON, b"\2"), (ON, b""), (ON, b"\1\0"), (BRIGHTNESS, struct.pack("<i", 101)):
            self.status(INVALID, c.write, self.iid(name), value)
        self.status(INVALID, c.ask, WRITE, self.iid(ON), b"")
        self.status(INVALID, c.ask, WRITE, self.iid(ON), b"\1\5\0")
        self.status(UNSUPPORTED, c.write, self.iid(TEMPERATURE_NOW), bytes(4))
        self.assertEqual(self.p.take(), [])

    def test_timed(self):
        _, c = self.paired()
        target = self.iid(TARGET)
        self.status(INVALID, c.write, target, b"\1")
        c.write_timed(target, b"\1")
        self.assertEqual(self.p.take(), [f"written {LOCK_TARGET} 1"])
        late = lambda: self.p.ask("skip 1100")
        self.status(UNSUPPORTED, lambda: c.write_timed(target, b"\0", 10, late))
        self.assertEqual(c.read(target), b"\1")

    def test_nothing_between_timed(self):
        _, c = self.paired()
        c.ask(TIMED_WRITE, self.iid(TARGET), tlv((VALUE, b"\1"), (8, 10)))
        with self.assertRaises(Denied):
            c.read(self.iid(ON))

    def test_execute_alone(self):
        _, c = self.paired()
        with self.assertRaises(Denied):
            c.ask(EXECUTE_WRITE, self.iid(TARGET))

    def test_without_pairing(self):
        c = self.connect()
        self.status(NOT_SECURED, c.read, self.iid(ON))
        self.status(NOT_SECURED, c.write, self.iid(ON), b"\1")
        self.assertEqual(c.read(self.iid((0x55, 0x4F))), b"\0")
        c.write(self.iid(IDENTIFY), b"\1")
        self.assertEqual(self.p.take(), ["identify"])
        Controller().pair(c, CODE)
        self.status(NOT_SECURED, c.write, self.iid(IDENTIFY), b"\1")

    def test_numbers(self):
        _, c = self.paired()
        self.status(WRONG_NUMBER, c.ask, READ, self.iid(ON) + 1, b"", self.iid(ON))
        self.status(UNSUPPORTED, c.ask, 0x12, self.iid(ON))


class Descriptions(Case):
    def test_signatures(self):
        c = self.connect()
        base = "0000%04x-0000-1000-8000-0026bb765291"
        uuid = lambda n: bytes.fromhex((base % n).replace("-", ""))[::-1]
        for (service, kind), (service_iid, iid) in self.p.numbers.items():
            t = c.signature(iid)
            self.assertEqual((t[4], t[6], t[7]), (uuid(kind), uuid(service), struct.pack("<H", service_iid)))
        t = c.signature(self.iid(BRIGHTNESS))
        self.assertEqual(t[10], struct.pack("<H", 0x3B0))
        self.assertEqual(t[12], bytes.fromhex("1000ad27010000"))
        self.assertEqual(t[13], struct.pack("<ii", 0, 100))
        self.assertNotIn(14, t)
        t = c.signature(self.iid(TEMPERATURE_NOW))
        self.assertEqual((t[10], t[12]), (struct.pack("<H", 0x390), bytes.fromhex("14002f27010000")))
        self.assertEqual((t[13], t[14]), (struct.pack("<ff", -40, 125), struct.pack("<f", 0.1)))
        self.assertEqual(c.signature(self.iid((0x55, 0x4C)))[10], b"\3\0")
        self.assertEqual(c.signature(self.iid(TARGET))[10], struct.pack("<H", 0x3B8))

    def test_services(self):
        c = self.connect()
        for service, want in (0xA2, 4), (0x43, 1):
            number, at = self.p.numbers[service, 0xA5]
            self.assertEqual(c.service(number, at), {15: bytes([want, 0]), 16: b""})
            self.assertEqual(c.service(0, at), {15: b"\0\0", 16: b""})
        self.status(UNSUPPORTED, c.service, self.p.numbers[ON][0], self.iid(ON))

    def test_in_small_parts(self):
        whole = self.connect().signature(self.iid(BRIGHTNESS))
        read = self.p.read
        self.p.read = lambda iid: read(iid, 20)
        self.assertEqual(self.connect(20).signature(self.iid(BRIGHTNESS)), whole)


class Events(Case):
    def test_connected(self):
        _, c = self.paired()
        for name in ON, BRIGHTNESS:
            self.p.ask(f"subscribe {self.p.place[self.iid(name)]} 1")
        self.assertIsNone(self.p.event())
        self.changed(LEVEL, 5)
        self.changed(LEVEL, 6)
        self.assertEqual(self.p.event(), self.iid(BRIGHTNESS))
        self.assertIsNone(self.p.event())
        self.assertEqual(c.read(self.iid(BRIGHTNESS)), struct.pack("<i", 6))
        c.write(self.iid(ON), b"\1")  # not to the one who did it
        self.assertIsNone(self.p.event())
        self.p.ask(f"subscribe {self.p.place[self.iid(BRIGHTNESS)]} 0")
        self.changed(LEVEL, 7)
        self.assertIsNone(self.p.event())

    def test_subscribed_before_verify(self):
        owner, _ = self.paired()
        c = self.connect()
        self.p.ask(f"subscribe {self.p.place[self.iid(ON)]} 1")
        self.changed(LAMP, 1)
        self.assertIsNone(self.p.event())
        owner.verify(c)
        self.changed(LAMP, 0)
        self.assertEqual(self.p.event(), self.iid(ON))

    def test_state_number(self):
        self.paired()
        self.p.ask("link 0")
        self.p.ask("skip 3100")
        before = self.state()
        self.assertGreater(self.p.air()[0], 20)
        self.changed(LAMP, 1)
        self.assertEqual((self.state(), self.p.air()[0]), (before + 1, 20))
        self.changed(LAMP, 0)
        self.assertEqual(self.state(), before + 1)
        self.p.ask("skip 3100")
        self.assertGreater(self.p.air()[0], 20)
        self.connect()
        self.p.ask("link 0")
        self.assertEqual(self.state(), before + 1)
        self.changed(LAMP, 1)
        self.assertEqual(self.state(), before + 2)

    def test_state_number_only_goes_up(self):
        owner, _ = self.paired()
        last, saved = self.state(), int(self.p.ask("saves"))
        for i in range(200):
            self.p.ask("link 1")
            self.p.ask("link 0")
            self.changed(LAMP, (i + 1) % 2)
            self.assertEqual(self.state(), last + 1)
            last += 1
        self.assertLess(int(self.p.ask("saves")) - saved, 6)
        self.restart()
        self.assertGreaterEqual(self.state(), last)
        self.assertLessEqual(self.state(), last + 96)

    def test_state_number_without_flash(self):
        """It waits, so that no restart can bring an old one back."""
        owner, _ = self.paired()
        self.changed(LAMP, 1)
        self.p.ask("link 0")
        self.p.ask("air")
        self.p.ask("store bad")
        for i in range(200):
            self.p.ask("link 1")
            self.p.ask("link 0")
            self.changed(LAMP, i % 2)
        last = self.state()
        self.p.ask("link 1")
        self.p.ask("link 0")
        self.changed(LAMP, 1)
        self.assertEqual(self.state(), last)
        self.restart()
        self.assertEqual(self.state(), last)
        self.changed(LAMP, 1)
        self.p.ask("air")
        self.assertEqual(self.state(), last + 1)
        self.p.ask("store bad")
        self.restart()
        self.assertGreater(self.state(), last + 1)

    def test_broadcast_key_ends(self):
        """Also if the restart leaves out its last number."""
        _, c = self.paired()
        level = self.iid(BRIGHTNESS)
        c.configure_protocol((1, b""))
        c.configure(level, (1, b"\1\0"), (2, 1))
        state = self.state()

        def near_end(store):
            at = len(store) - STORE_BLE
            return store[:at] + struct.pack("<HH", state + 90, state + 80) + store[at + 4 :]

        self.restart(near_end)
        self.changed(LEVEL, 42)
        self.p.ask("air")
        regular(self.p.air()[1])  # no broadcast
        self.assertEqual(self.store.read_bytes()[-STORE_BLE + 2 : -STORE_BLE + 36], bytes(34))

    def test_broadcasts(self):
        _, c = self.paired()
        level = self.iid(BRIGHTNESS)
        self.assertEqual(c.configure(level), {1: b"\0\0"})
        t = c.configure_protocol((1, b""), (2, b""), (3, b"abcdef"))
        self.assertEqual((t[2], t[3], len(t[4])), (b"\1", b"abcdef", 32))
        self.assertEqual(c.configure(level, (1, b"\1\0"), (2, 1)), {2: b"\1", 1: b"\1\0"})
        state = struct.unpack("<H", t[1])[0]
        for restart in False, True:
            self.p.ask("link 0")
            if restart:
                self.restart()
                state = self.state()
            for value in 42, 43:
                self.changed(LEVEL, value)
                state += 1
                interval, data, _ = self.p.air()
                want = b"abcdef", level, struct.pack("<i", value) + bytes(4)
                self.assertEqual((interval, broadcast(data, t[4], state)), (20, want))
            self.p.ask("skip 3100")
            self.assertEqual((self.p.air()[0], self.state()), (20, state))
            self.p.ask("skip 3100")
            self.assertGreater(self.p.air()[0], 20)

    def test_wrong_configurations(self):
        _, c = self.paired()
        level = self.iid(BRIGHTNESS)
        for items in ((1, b"\2\0"),), ((1, b"\1"),), ((2, 1),), ((1, b"\0\0"), (2, 1)), ((1, b"\1\0"), (2, 4)):
            self.status(INVALID, c.configure, level, *items)
        self.status(INVALID, c.configure, self.iid(NAME), (1, b"\1\0"))
        self.status(INVALID, c.configure_protocol, (3, b"abc"))
        self.status(UNSUPPORTED, self.connect().ask, CONFIGURE, level)


class Air(Case):
    def test_advertisement(self):
        interval, data, response = self.p.air()
        self.assertEqual(interval, 20)
        self.assertEqual(parse_air(data)[1], b"\6")
        self.assertEqual(parse_air(response)[9], b"Test lamp")
        t = regular(data)
        self.assertEqual((t["unpaired"], t["category"], t["state"], t["version"]), (1, 5, 1, 2))
        self.assertEqual(len(t["hash"]), 4)
        self.assertLessEqual(len(data), 31)
        self.paired()
        self.assertEqual(regular(self.p.air()[1])["unpaired"], 0)


class Times(Case):
    def ends(self, ms):
        self.p.take()
        self.p.ask(f"skip {ms - 300}")
        self.assertEqual(self.p.take(), [])
        self.p.ask("skip 300")
        self.p.ask("skip 300")  # the link stays a moment longer, for a last reply
        self.assertEqual(self.p.take(), ["gone"])

    def test_nothing_happens(self):
        self.connect()
        self.ends(10000)

    def test_secured_and_silent(self):
        _, c = self.paired()
        self.ends(30000)

    def test_no_reply_read(self):
        _, c = self.paired()
        c.put(self.iid(ON), struct.pack("<BBBH", 0, READ, 1, self.iid(ON)))
        self.ends(10000)


class Broken(Case):
    def test_not_encrypted(self):
        _, c = self.paired()
        with self.assertRaises(Denied):
            self.p.write(self.iid(ON), struct.pack("<BBBH", 0, READ, 1, self.iid(ON)))
        self.p.ask("skip 250")
        self.assertEqual(self.p.take(), ["gone"])

    def test_replayed(self):
        _, c = self.paired()
        c.read(self.iid(ON))
        c.sent -= 1
        with self.assertRaises(Denied):
            c.read(self.iid(ON))

    def test_too_long(self):
        c = self.connect()
        self.status(INVALID, c.ask, WRITE, self.iid((0x55, 0x4C)), bytes(2000))
        Controller().pair(c, CODE)

    def test_random_input(self):
        seed = random.randrange(2**32)
        print(f"random input with seed {seed}")
        r = random.Random(seed)
        owner = Controller()
        owner.pair(self.connect(), CODE)
        iids = list(self.p.place)
        for _ in range(300):
            c = self.connect(r.choice([20, 100, 512]))
            if r.random() < 0.6:
                owner.verify(c)
            for _ in range(r.randrange(1, 12)):
                at = r.choice(iids)
                body = b"".join(
                    bytes([r.choice([0, 1, 2, 3, 5, 6, 8, 9, 14]), n]) + r.randbytes(n + r.choice([0, 0, 0, 1, -1]) * (n > 0))
                    for n in r.choices([0, 1, 1, 2, 4, 6, 32, 255], k=r.randrange(5))
                )
                try:
                    c.ask(r.randrange(1, 10), r.choice([at, at, at, r.randrange(70)]), body, at)
                except Status:
                    pass
                except Denied:
                    break
            if r.random() < 0.3:
                try:
                    self.p.write(r.choice(iids), r.randbytes(r.randrange(1, 40)))
                    self.p.read(r.choice(iids), r.randrange(21, 512))
                except Denied:
                    pass
        owner.verify(self.connect())


if __name__ == "__main__":
    unittest.main()
