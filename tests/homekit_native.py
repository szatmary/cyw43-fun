"""Tests of modules/net/homekit on a PC: python tests/homekit_native.py. Needs a C compiler with sanitizers and the
Python package cryptography.

The engine, which normally runs in the chip, works here on 127.0.0.1, see tests/homekit/program.c. The controller,
homekit_controller.py, shares no code with it. Nothing else is contacted.
"""

import base64
import concurrent.futures
import hashlib
from pathlib import Path
import queue
import random
import socket
import subprocess
import tempfile
import threading
import time
import unittest

from homekit_controller import (
    METHOD, PROOF, PUBLIC_KEY, SEALED, STATE, Connection, Controller, N, Refused,
    add_pairing, list_pairings, remove_pairing, srp, tlv,
)  # fmt: skip

ROOT = Path(__file__).resolve().parents[1]
CODE = "482-17-593"
AUTHENTICATION, MAX_PEERS, MAX_TRIES, UNAVAILABLE, BUSY = 2, 4, 5, 6, 7
LAMP, LEVEL, HUE, TEMPERATURE, LOCK, LOCK_TARGET, PRESS, MIREDS = range(8)  # accessory.h
FAILURES = 42  # place of hk_store_t.failures
ENDED = (EOFError, ConnectionError)
build = Path()


def setUpModule():
    global build
    folder = tempfile.TemporaryDirectory()
    unittest.addModuleCleanup(folder.cleanup)
    build = Path(folder.name)
    net, test = ROOT / "modules/net", ROOT / "tests/homekit"
    homekit, crypto, http = net / "homekit", net / "crypto", net / "http"
    flags = "-g -O1 -Wall -Wextra -Werror -Wno-unused-parameter -Wno-sign-compare".split()
    flags += ["-fsanitize=address,undefined", "-fno-sanitize-recover=all"]
    flags += [f"-I{p}" for p in (homekit, test, crypto, ROOT / "tests/mock")]
    common = [*(f for f in homekit.glob("hk_*.c") if "ble" not in f.name), homekit / "homekit_table.c", *crypto.glob("crypto_*.c")]
    common += [crypto / "monocypher-ed25519.c", crypto / "sha256.c", ROOT / "tests/sha256_blocks.c"]
    common += [http / "http_conn.c", http / "http_in.c"]

    def make(name, *files):
        subprocess.run(["cc", *flags, *(test / f for f in files), *common, "-o", build / name], check=True)

    with concurrent.futures.ThreadPoolExecutor() as pool:
        jobs = [
            pool.submit(make, "program", "program.c", "store.c"),
            pool.submit(make, "fuzz", "fuzz.c"),
            pool.submit(make, "vectors", "vectors_main.c", "vectors.c"),
            pool.submit(make, "slices", "slices.c"),
            pool.submit(make, "flash", "flash.c", homekit / "homekit_flash.c"),
        ]
        for job in jobs:
            job.result()


class Program:
    def __init__(self, store, most=700):
        self.errors = tempfile.TemporaryFile()
        command = [build / "program", store, str(most)]
        pipe = subprocess.PIPE
        self.process = subprocess.Popen(command, stdin=pipe, stdout=pipe, stderr=self.errors, text=True)
        self.lines = queue.Queue()
        self.port = int(self.process.stdout.readline())
        self.thread = threading.Thread(target=self.read)
        self.thread.start()

    def read(self):
        for line in self.process.stdout:
            self.lines.put(line.strip())

    def line(self):
        return self.lines.get(timeout=10)

    def command(self, text):
        self.process.stdin.write(text + "\n")
        self.process.stdin.flush()
        return self.line()

    def stop(self):
        """Ends like a power cut: nothing is saved here."""
        alive = self.process.poll() is None
        self.process.kill()
        self.process.wait()
        self.thread.join()
        self.process.stdin.close()
        self.process.stdout.close()
        self.errors.seek(0)
        text = self.errors.read().decode()
        self.errors.close()
        assert alive and not text, text


class Case(unittest.TestCase):
    most = 700

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.store = Path(folder.name) / "store"
        self.program = Program(self.store, self.most)
        self.addCleanup(lambda: self.program.stop())

    def restart(self, change=lambda store: store):
        self.program.stop()
        self.store.write_bytes(change(self.store.read_bytes()))
        self.program = Program(self.store, self.most)

    def connect(self):
        c = Connection(self.program.port)
        self.addCleanup(c.close)
        return c

    def paired(self):
        """A controller that is paired, and its connection."""
        owner = Controller()
        c = self.connect()
        owner.pair(c, CODE)
        self.assertEqual(self.program.line(), "paired 1")
        owner.verify(c)
        return owner, c

    def secured(self, owner):
        c = self.connect()
        owner.verify(c)
        return c

    def records(self):
        return dict(r.split("=", 1) for r in self.program.command("records").split(";") if r)

    def refused(self, error, call, *arguments):
        with self.assertRaises(Refused) as e:
            call(*arguments)
        self.assertEqual(e.exception.args, (error,))

    def ids(self, c):
        """{(service type, characteristic type): iid}"""
        _, all = c.json("GET", "/accessories")
        services = all["accessories"][0]["services"]
        return {(s["type"], x["type"]): x["iid"] for s in services for x in s["characteristics"]}


class Parts(unittest.TestCase):
    def run_it(self, *command):
        r = subprocess.run([build / command[0], *command[1:]], capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stderr), (0, ""), command)
        return r.stdout

    def test_published_vectors(self):
        lines = self.run_it("vectors").splitlines()
        self.assertEqual([line[-2:] for line in lines], [" 1"] * 11, lines)

    def test_slices(self):
        self.run_it("slices", str(random.randrange(2**31)))

    def test_power_cut_while_saving(self):
        self.run_it("flash")

    def test_random_input(self):
        seed = str(random.randrange(2**31))
        print(f"fuzz with seed {seed}: {self.run_it('fuzz', seed, '20').strip()}")


class Pairing(Case):
    def test_discovery(self):
        r = self.records()
        want = {"c#": "1", "ff": "0", "md": "Pico W", "pv": "1.1", "s#": "1", "sf": "1", "ci": "5"}
        self.assertEqual({k: r[k] for k in want}, want)
        self.assertRegex(r["id"], "^([0-9A-F]{2}:){5}[0-9A-F]{2}$")
        digest = hashlib.sha512(b"CY43" + r["id"].encode()).digest()
        self.assertEqual(r["sh"], base64.b64encode(digest[:4]).decode())
        owner, c = self.paired()
        self.assertEqual(self.records()["sf"], "0")
        self.assertEqual(owner.accessory.decode(), r["id"])

    def test_after_restart(self):
        owner, _ = self.paired()
        before = self.records()
        self.restart()
        self.assertEqual(self.records(), before)
        c = self.secured(owner)
        self.assertEqual(c.json("GET", "/accessories")[0], 200)
        self.refused(UNAVAILABLE, Controller(b"x").pair, self.connect(), CODE)

    def test_wrong_code(self):
        c, owner = self.connect(), Controller()
        for _ in range(3):
            self.refused(AUTHENTICATION, owner.pair, c, "482-17-594")
        owner.pair(c, CODE)

    def test_tries_are_kept(self):
        owner = Controller()
        self.refused(AUTHENTICATION, owner.pair, self.connect(), "482-17-594")
        self.assertEqual(self.store.read_bytes()[FAILURES], 1)
        self.restart(lambda store: store[:FAILURES] + b"\x63" + store[FAILURES + 1 :])
        c = self.connect()
        self.refused(AUTHENTICATION, owner.pair, c, "482-17-594")
        self.refused(MAX_TRIES, owner.pair, c, CODE)
        self.restart()
        self.refused(MAX_TRIES, owner.pair, self.connect(), CODE)

    def test_one_at_a_time(self):
        first, second = self.connect(), self.connect()
        a, b = Controller(b"a"), Controller(b"b")
        a.setup_start(first)
        self.refused(BUSY, b.setup_start, second)
        first.close()
        for _ in range(100):  # the accessory notices that soon
            try:
                b.pair(second, CODE)
                return
            except Refused as e:
                self.assertEqual(e.args, (BUSY,))
        self.fail("still busy")

    def test_forgotten_one(self):
        Controller(b"a").setup_start(self.connect())
        self.program.command("skip 301000")
        Controller(b"b").pair(self.connect(), CODE)

    def test_new_numbers_for_each_try(self):
        c, owner = self.connect(), Controller()
        seen = {owner.setup_start(c)[1] for _ in range(3)}
        self.assertEqual(len(seen), 3)

    def test_short_public_key(self):
        """The public key of this secret starts with a zero byte, which is not sent."""
        c, owner = self.connect(), Controller()
        secret = hashlib.sha512(b"a 219").digest()[:32]
        self.assertEqual(len(srp(CODE, *owner.setup_start(c), secret)[0]), 383)
        K = owner.setup_prove(c, CODE, *owner.setup_start(c), secret)
        owner.setup_exchange(c, K)
        owner.verify(c)

    def test_bad_public_key(self):
        for key in (b"\0", bytes(384), N.to_bytes(384, "big")):
            c = self.connect()
            Controller().setup_start(c)
            items = (STATE, 3), (PUBLIC_KEY, key), (PROOF, bytes(64))
            body = c.pairing("/pair-setup", *items)
            self.assertEqual(body, tlv((STATE, 4), (7, AUTHENTICATION)))

    def test_wrong_signature(self):
        c, owner = self.connect(), Controller()
        K = owner.setup_prove(c, CODE, *owner.setup_start(c))
        self.refused(AUTHENTICATION, owner.setup_exchange, c, K, True)
        owner.pair(c, CODE)
        self.refused(AUTHENTICATION, owner.verify, c, True)
        owner.verify(c)

    def test_wrong_order(self):
        """Steps without the ones before them, and keys that make the result known to anybody."""
        for items in ([(STATE, 5), (SEALED, bytes(150))], [(STATE, 3), (PUBLIC_KEY, b"\2"), (PROOF, bytes(64))],
                      [(STATE, 2)], [(STATE, 1)], [(STATE, 1), (METHOD, 9)]):  # fmt: skip
            self.assertEqual(self.connect().ask("POST", "/pair-setup", tlv(*items))[0], 400)
        for items in ([(STATE, 3), (SEALED, bytes(150))], [(STATE, 1), (PUBLIC_KEY, bytes(32))],
                      [(STATE, 1), (PUBLIC_KEY, bytes(31))]):  # fmt: skip
            self.assertEqual(self.connect().ask("POST", "/pair-verify", tlv(*items))[0], 400)

    def test_exchange_needs_the_code(self):
        c, owner = self.connect(), Controller()
        start = owner.setup_start(c)
        self.refused(AUTHENTICATION, owner.setup_prove, c, "482-17-594", *start)
        self.assertEqual(c.ask("POST", "/pair-setup", tlv((STATE, 5), (SEALED, bytes(150))))[0], 400)

    def test_unknown_controller(self):
        owner, _ = self.paired()
        other = Controller()
        other.accessory, other.accessory_key = owner.accessory, owner.accessory_key
        self.refused(AUTHENTICATION, other.verify, self.connect())  # the same name, another key
        other.name = b"somebody"
        self.refused(AUTHENTICATION, other.verify, self.connect())


class Pairings(Case):
    def guest(self, owner, name):
        g = Controller(name)
        g.accessory, g.accessory_key = owner.accessory, owner.accessory_key
        return g

    def test_add_list_remove(self):
        owner, c = self.paired()
        guests = [self.guest(owner, b"guest%d" % i) for i in range(15)]
        for g in guests:
            add_pairing(c, g)
        self.refused(MAX_PEERS, add_pairing, c, Controller(b"one more"))
        add_pairing(c, guests[0], 1)  # only other permissions
        self.refused(1, add_pairing, c, Controller(b"guest1"))  # another key
        want = {g.name: (g.public, g is guests[0]) for g in guests} | {owner.name: (owner.public, 1)}
        self.assertEqual(list_pairings(c), want)
        self.restart()
        c, guest, other = self.secured(owner), self.secured(guests[3]), self.secured(guests[4])
        self.assertEqual(list_pairings(c), want)
        self.assertEqual(guest.json("GET", "/accessories")[0], 200)
        for call in (list_pairings, guest), (add_pairing, guest, guests[3], 1), (remove_pairing, guest, b"x"):
            self.refused(AUTHENTICATION, *call)
        remove_pairing(c, guests[3].name)
        remove_pairing(c, guests[3].name)  # again is no error
        with self.assertRaises(ENDED):
            guest.json("GET", "/accessories")
        self.assertEqual(other.json("GET", "/accessories")[0], 200)
        self.refused(AUTHENTICATION, guests[3].verify, self.connect())

    def test_last_administrator(self):
        owner, c = self.paired()
        guest = self.guest(owner, b"guest")
        add_pairing(c, guest)
        g = self.secured(guest)
        remove_pairing(c, owner.name)
        self.assertEqual(self.program.line(), "paired 0")
        for connection in c, g:
            with self.assertRaises(ENDED):
                connection.json("GET", "/accessories")
        self.assertEqual(self.records()["sf"], "1")
        self.refused(AUTHENTICATION, guest.verify, self.connect())
        owner.pair(self.connect(), CODE)


class Storage(Case):
    """The phones, the engine and the flash have to agree on the pairings, also when saving fails."""

    def setUp(self):
        super().setUp()
        self.pool = concurrent.futures.ThreadPoolExecutor()
        self.addCleanup(self.pool.shutdown)

    def store_is(self, how):
        self.program.command("store " + how)

    def agree(self):
        """What the phones see is in the flash, if not now then at the next attempt."""
        self.program.command("skip 10000")
        end = time.time() + 5
        while self.program.command("same") != "1":
            self.assertLess(time.time(), end)

    def begin(self, call, *arguments):
        """A request that has to wait for the flash."""
        job = self.pool.submit(call, *arguments)
        with self.assertRaises(concurrent.futures.TimeoutError):
            job.result(0.3)
        return job

    def unchanged(self, owner, before):
        c = self.secured(owner)
        self.assertEqual(list_pairings(c), before)
        self.agree()
        self.restart()
        c = self.secured(owner)
        self.assertEqual(list_pairings(c), before)
        return c

    def unpaired(self, owner):
        self.assertEqual(self.records()["sf"], "1")
        self.agree()
        self.restart()
        self.assertEqual(self.records()["sf"], "1")
        self.assertNotIn(owner.public, self.store.read_bytes())

    def proven(self):
        """Just before the last step of pair-setup"""
        owner, c = Controller(), self.connect()
        return owner, c, owner.setup_prove(c, CODE, *owner.setup_start(c))

    def test_pair_setup_fails(self):
        for how in "fail 1", "bad":
            with self.subTest(how):
                owner = Controller()
                self.store_is(how)
                self.refused(1, owner.pair, self.connect(), CODE)
                self.store_is("good")
                self.unpaired(owner)
        self.paired()

    def test_pair_setup_waits(self):
        owner, c, K = self.proven()
        self.store_is("slow")
        job = self.begin(owner.setup_exchange, c, K)
        self.assertEqual(self.records()["sf"], "1")  # not before it is saved
        self.store_is("end good")
        job.result(5)
        self.assertEqual(self.program.line(), "paired 1")
        owner.verify(self.connect())
        self.agree()

    def test_pair_setup_too_late(self):
        for how in "waits", "slow":
            with self.subTest(how):
                owner, c, K = self.proven()
                self.store_is(how)
                job = self.begin(self.refused, 1, owner.setup_exchange, c, K)
                self.program.command("skip 5000")
                job.result(5)
                self.store_is("good" if how == "waits" else "end good")
                self.unpaired(owner)

    def test_phone_leaves(self):
        for how in "waits", "slow":
            with self.subTest(how):
                owner, c, K = self.proven()
                self.store_is(how)
                c.socket.settimeout(0.3)
                with self.assertRaises(socket.timeout):
                    owner.setup_exchange(c, K)
                c.close()
                for _ in range(3):
                    self.records()  # it has time to notice
                self.store_is("good" if how == "waits" else "end good")
                self.unpaired(owner)
        self.paired()

    def changes(self, owner, guest):
        """The last one removes all: no administrator is left."""
        return (add_pairing, Controller(b"other")), (add_pairing, guest, 1), (remove_pairing, guest.name), (remove_pairing, owner.name)

    def with_guest(self):
        owner, c = self.paired()
        guest = Controller(b"guest")
        guest.accessory, guest.accessory_key = owner.accessory, owner.accessory_key
        add_pairing(c, guest)
        return owner, guest, c, list_pairings(c)

    def test_changes_fail(self):
        owner, guest, c, before = self.with_guest()
        for how in "fail 1", "bad":
            for call, *arguments in self.changes(owner, guest):
                with self.subTest(how, call=call.__name__, arguments=arguments):
                    g = self.secured(guest)
                    self.store_is(how)
                    self.refused(1, call, c, *arguments)
                    self.assertEqual(list_pairings(c), before)
                    self.assertEqual(g.json("GET", "/accessories")[0], 200)
                    guest.verify(self.connect())
                    self.store_is("good")
                    c = self.unchanged(owner, before)

    def test_changes_too_late(self):
        owner, guest, c, before = self.with_guest()
        for how in "waits", "slow":
            for call, *arguments in self.changes(owner, guest):
                with self.subTest(how, call=call.__name__, arguments=arguments):
                    self.store_is(how)
                    job = self.begin(self.refused, 1, call, c, *arguments)
                    self.assertEqual(list_pairings(self.secured(owner)), before)
                    self.program.command("skip 5000")
                    job.result(5)
                    self.store_is("good" if how == "waits" else "end good")
                    c = self.unchanged(owner, before)

    def test_each_save_fails(self):
        """The same work, and each time another one of its saves fails."""
        for n in range(1, 7):
            with self.subTest(n=n):
                owner, c = self.paired()
                now = list_pairings(c)
                guests = [Controller(b"guest%d" % i) for i in range(3)]
                self.store_is(f"fail {n}")
                refusals = 0
                for call, g in [(add_pairing, g) for g in guests] + [(remove_pairing, g.name) for g in guests]:
                    try:
                        call(c, g)
                        if call is add_pairing:
                            now[g.name] = g.public, 0
                        else:
                            now.pop(g, None)
                    except Refused as e:
                        self.assertEqual(e.args, (1,))
                        refusals += 1
                    self.assertEqual(list_pairings(c), now)
                self.assertEqual(refusals, 1)
                c = self.unchanged(owner, now)
                remove_pairing(c, owner.name)
                self.assertEqual(self.program.line(), "paired 0")

    def test_two_at_once(self):
        owner, c = self.paired()
        d = self.secured(owner)
        self.store_is("slow")
        one = self.begin(add_pairing, c, Controller(b"one"))
        two = self.begin(add_pairing, d, Controller(b"two"))
        self.store_is("end bad")
        self.assertEqual(one.exception(5).args, (1,))
        two.result(5)
        self.assertEqual(set(list_pairings(c)), {owner.name, b"two"})
        self.agree()

    def test_who_asked_has_left(self):
        owner, c = self.paired()
        self.store_is("slow")
        c.socket.settimeout(0.3)
        with self.assertRaises(socket.timeout):
            add_pairing(c, Controller(b"one"))
        c.close()
        self.records()
        self.store_is("end good")
        self.agree()
        self.assertEqual(set(list_pairings(self.secured(owner))), {owner.name, b"one"})

    def test_wrong_code_is_counted(self):
        self.store_is("fail 1")
        self.refused(AUTHENTICATION, Controller().pair, self.connect(), "482-17-594")
        self.agree()
        self.assertEqual(self.store.read_bytes()[FAILURES], 1)

    def test_rests_after_a_failure(self):
        self.store_is("fail 1")
        self.refused(AUTHENTICATION, Controller().pair, self.connect(), "482-17-594")
        saves = self.program.command("saves")
        self.program.command("skip 9000")
        for _ in range(50):
            self.assertEqual(self.program.command("saves"), saves)
        self.agree()


class Values(Case):
    def write(self, c, *items, **more):
        return c.json("PUT", "/characteristics", {"characteristics": list(items), **more})

    def statuses(self, r):
        self.assertEqual(r[0], 207)
        return [x["status"] for x in r[1]["characteristics"]]

    def test_accessories(self):
        _, c = self.paired()
        status, headers, _ = c.ask("GET", "/accessories")
        self.assertEqual((status, headers["content-type"]), (200, "application/hap+json"))
        _, all = c.json("GET", "/accessories")
        (accessory,) = all["accessories"]
        services = accessory["services"]
        self.assertEqual(accessory["aid"], 1)
        self.assertEqual([s["type"] for s in services], ["3E", "A2", "43", "8A", "45", "89"])
        iids = [i for s in services for i in (s["iid"], *(x["iid"] for x in s["characteristics"]))]
        self.assertEqual(iids, list(range(1, len(iids) + 1)))
        kinds = [{x["type"]: x for x in s["characteristics"]} for s in services]
        self.assertEqual(kinds[0]["14"], {"iid": 2, "type": "14", "perms": ["pw"], "format": "bool"})
        self.assertEqual(kinds[0]["23"]["value"], "Test lamp")
        self.assertEqual(kinds[3]["23"]["value"], 'Room "1" \xe4')
        want = {"format": "float", "unit": "celsius", "minValue": -40, "maxValue": 125, "minStep": 0.1, "value": 0}
        self.assertEqual(want | kinds[3]["11"], kinds[3]["11"])
        self.assertEqual(kinds[2]["25"]["perms"], ["pr", "pw", "ev"])
        self.assertEqual(kinds[2]["CE"]["value"], 250)
        self.assertIsNone(kinds[5]["73"]["value"])

    def test_read(self):
        _, c = self.paired()
        ids = self.ids(c)
        lamp, room, identify = ids["43", "25"], ids["8A", "11"], ids["3E", "14"]
        self.program.command(f"set {TEMPERATURE} 21.3")
        status, r = c.json("GET", f"/characteristics?id=1.{lamp},1.{room}")
        want = [{"aid": 1, "iid": lamp, "value": False}, {"aid": 1, "iid": room, "value": 21.3}]
        self.assertEqual((status, r["characteristics"]), (200, want))
        status, r = c.json("GET", f"/characteristics?id=1.{lamp}&meta=1&perms=1&type=1&ev=1")
        want = {"format": "bool", "perms": ["pr", "pw", "ev"], "type": "25", "ev": False, "value": False}
        self.assertEqual((status, want | r["characteristics"][0]), (200, r["characteristics"][0]))
        r = c.json("GET", f"/characteristics?id=1.{lamp},1.{identify},1.999,2.{lamp}")
        self.assertEqual(self.statuses(r), [0, -70405, -70409, -70409])
        for bad in "", "?id=", "?id=1", "?id=1.", "?id=1.2,", "?id=1.2x", "?id=99999999999.1", "?meta=1":
            self.assertEqual(c.ask("GET", "/characteristics" + bad)[0], 400, bad)
        many = ",".join([f"1.{lamp}"] * 250)
        status, r = c.json("GET", f"/characteristics?id={many}")
        self.assertEqual((status, len(r["characteristics"])), (200, 250))

    def test_write(self):
        _, c = self.paired()
        ids = self.ids(c)
        lamp, level, hue = ids["43", "25"], ids["43", "8"], ids["43", "13"]
        mireds, room = ids["43", "CE"], ids["8A", "11"]
        for iid, number, values in (
            (lamp, LAMP, (True, False, 1, 0)),
            (level, LEVEL, (0, 100, 50.0, 5e1)),
            (hue, HUE, (0, 360, 12.5)),
            (mireds, MIREDS, (140, 500)),
        ):
            for v in values:
                self.assertEqual(self.write(c, {"aid": 1, "iid": iid, "value": v}), (204, None))
                self.assertEqual(self.program.line(), f"written {number} {float(v):g}")
        for iid, values in (
            (lamp, (2, -1, 0.5, None, "1", [1], {})),
            (level, (101, -1, 0.5, True, 1e99, None, "50")),
            (hue, (360.5, -0.1, 1e39, "1", True)),
            (mireds, (139, 501, -200, 2**32 + 200, 2**64)),
        ):
            for v in values:
                status, r = self.write(c, {"aid": 1, "iid": iid, "value": v})
                want = [{"aid": 1, "iid": iid, "status": -70410}]
                self.assertEqual((status, r and r["characteristics"]), (207, want), v)
        items = {"iid": lamp, "value": 1}, {"iid": room, "value": 1}, {"iid": 99, "value": 1}, {"iid": level}
        r = self.write(c, *({"aid": 1} | i for i in items))
        self.assertEqual(self.statuses(r), [0, -70404, -70409, -70410])
        self.assertEqual(self.program.line(), f"written {LAMP} 1")
        status, r = self.write(c, {"aid": 1, "iid": level, "value": 7, "r": True})
        self.assertEqual((status, r["characteristics"][0]["value"]), (207, 7))
        self.assertEqual(self.write(c), (204, None))

    def test_all_or_nothing(self):
        """A mistake at the end of the JSON must not leave the first half done."""
        _, c = self.paired()
        lamp = self.ids(c)["43", "25"]
        good = b'{"characteristics":[{"aid":1,"iid":%d,"value":true}]}' % lamp
        for bad in (good[:-1], good[:-2], good + b"x", good.replace(b"true", b"tru"), good.replace(b"]}", b",]}"),
                    b"", b"[]", b"{}", b"\0", good.replace(b'"aid"', b'"bid"'), b"[" * 1000):  # fmt: skip
            self.assertEqual(c.ask("PUT", "/characteristics", bad)[0], 400, bad)
        self.assertFalse(c.json("GET", f"/characteristics?id=1.{lamp}")[1]["characteristics"][0]["value"])
        self.assertTrue(self.program.lines.empty())

    def test_timed(self):
        _, c = self.paired()
        target = self.ids(c)["45", "1E"]
        item = {"aid": 1, "iid": target, "value": 1}
        self.assertEqual(self.statuses(self.write(c, item)), [-70410])
        self.assertEqual(self.statuses(self.write(c, item, pid=5)), [-70410])
        self.assertEqual(c.json("PUT", "/prepare", {"ttl": 2000, "pid": 2**63 + 5}), (200, {"status": 0}))
        self.assertEqual(self.write(c, item, pid=2**63 + 5), (204, None))
        self.assertEqual(self.program.line(), f"written {LOCK_TARGET} 1")
        self.assertEqual(self.statuses(self.write(c, item, pid=2**63 + 5)), [-70410])  # only once
        c.json("PUT", "/prepare", {"ttl": 2000, "pid": 6})
        self.program.command("skip 2500")
        self.assertEqual(self.statuses(self.write(c, item, pid=6)), [-70410])
        self.assertEqual(c.ask("PUT", "/prepare", b'{"ttl":1}')[0], 400)

    def test_events(self):
        owner, a = self.paired()
        b = self.secured(owner)
        ids = self.ids(a)
        lamp, room, press = ids["43", "25"], ids["8A", "11"], ids["89", "73"]
        for c in a, b:
            items = ({"aid": 1, "iid": i, "ev": True} for i in (lamp, room, press))
            self.assertEqual(self.write(c, *items), (204, None))
        self.assertEqual(self.statuses(self.write(a, {"aid": 1, "iid": ids["3E", "23"], "ev": True})), [-70406])
        self.write(a, {"aid": 1, "iid": lamp, "value": True})
        self.assertEqual(self.program.line(), f"written {LAMP} 1")
        self.assertEqual(b.event(), {lamp: True})
        # The next one has to wait a second, so these come together
        self.program.command(f"set {TEMPERATURE} 20")
        self.program.command(f"set {TEMPERATURE} 20.5")
        self.program.command(f"set {LAMP} 0")
        self.assertEqual(b.event(), {lamp: False, room: 20.5})
        seen = [a.event()]
        while lamp not in seen[-1]:
            seen.append(a.event())
        self.assertEqual([e[lamp] for e in seen if lamp in e], [False])  # not its own write
        for _ in range(3):  # buttons do not wait, and each press counts
            self.program.command(f"set {PRESS} 1")
            self.assertEqual(b.event(), {press: 1})
        self.write(b, *({"aid": 1, "iid": i, "ev": False} for i in (lamp, room, press)))
        self.program.command("skip 2000")
        self.program.command(f"set {TEMPERATURE} 22")
        self.assertEqual(b.json("GET", f"/characteristics?id=1.{room}")[1]["characteristics"][0]["value"], 22)
        self.assertEqual(b.events, [])

    def test_values_of_the_application(self):
        self.assertEqual(self.program.command(f"set {TEMPERATURE} 20"), "set 1")
        for number, value in (TEMPERATURE, 126), (TEMPERATURE, "nan"), (LAMP, 2), (LEVEL, 101), (77, 1):
            self.assertEqual(self.program.command(f"set {number} {value}"), "set 0")

    def test_identify(self):
        c = self.connect()
        self.assertEqual(c.ask("POST", "/identify")[0], 204)
        self.assertEqual(self.program.line(), "identify")
        _, c = self.paired()
        for any in c, self.connect():
            self.assertEqual(any.json("POST", "/identify"), (400, {"status": -70401}))
        self.write(c, {"aid": 1, "iid": 2, "value": True})
        self.assertEqual(self.program.line(), "identify")

    def test_without_pairing(self):
        for method, path in (("GET", "/accessories"), ("GET", "/characteristics?id=1.2"), ("GET", "/nothing"),
                             ("PUT", "/characteristics"), ("PUT", "/prepare"), ("POST", "/pairings")):  # fmt: skip
            self.assertEqual(self.connect().json(method, path), (470, {"status": -70401}))

    def test_paths(self):
        _, c = self.paired()
        self.assertEqual(c.ask("GET", "/nothing")[0], 404)
        self.assertEqual(c.ask("POST", "/accessories")[0], 405)
        self.assertEqual(c.ask("GET", "/pair-setup")[0], 405)
        self.assertEqual(c.ask("POST", "/pair-setup", tlv((STATE, 1), (METHOD, 0)))[0], 400)

    def test_small_frames(self):
        _, c = self.paired()
        lamp = self.ids(c)["43", "25"]
        body = b'{"characteristics":[{"aid":1,"iid":%d,"value":true}]}' % lamp
        for most in 1, 2, 7, 100:
            self.assertEqual(c.ask("PUT", "/characteristics", body, most=most)[0], 204)

    def test_two_at_once(self):
        """The next request is there before the reply."""
        _, c = self.paired()
        c.send(b"GET /accessories HTTP/1.1\r\nHost: x\r\n\r\n" * 5)
        replies = [c.reply() for _ in range(5)]
        self.assertEqual([r[0] for r in replies], [200] * 5)
        self.assertEqual(len({r[2] for r in replies}), 1)

    def test_bad_frames(self):
        owner, _ = self.paired()
        request = b"GET /accessories HTTP/1.1\r\nHost: x\r\n\r\n"
        for replies, change in (
            (0, lambda d: d[:-1] + bytes([d[-1] ^ 1])),
            (0, lambda d: bytes([d[0] ^ 1]) + d[1:]),
            (0, lambda d: b"\0\0" + d),
            (0, lambda d: b"\1\4" + d),
            (1, lambda d: d + d),  # the same frame again
        ):
            c, seen = self.secured(owner), 0
            c.socket.sendall(change(c.seal(request)) + bytes(1100))
            with self.assertRaises(ENDED):
                while True:
                    c.reply()
                    seen += 1
            self.assertLessEqual(seen, replies)

    def test_too_long(self):
        _, c = self.paired()
        with self.assertRaises(ENDED):
            c.ask("PUT", "/characteristics", b'{"characteristics":[' + b" " * 3000 + b"]}")
        self.assertEqual(self.connect().ask("GET", "/")[0], 470)

    def test_stays_open(self):
        _, c = self.paired()
        for _ in range(3):
            self.program.command("skip 3600000")
            self.assertEqual(c.json("GET", "/accessories")[0], 200)
        silent = self.connect()
        silent.ask("GET", "/")
        self.program.command("skip 61000")
        with self.assertRaises(ENDED):
            silent.more()

    def test_many_connections(self):
        owner, first = self.paired()
        all = [first] + [self.secured(owner) for _ in range(7)]
        for c in all:
            self.assertEqual(c.json("GET", "/accessories")[0], 200)
        with self.assertRaises(ENDED):
            self.connect().ask("GET", "/")
        all.pop().close()
        strangers = [self.connect() for _ in range(3)]  # they make room for each other
        self.assertEqual(strangers[-1].ask("GET", "/")[0], 470)
        self.secured(owner)
        for c in all:
            self.assertEqual(c.json("GET", "/accessories")[0], 200)


class Pieces(Values):
    """Everything again with a few bytes at a time."""

    most = 3


if __name__ == "__main__":
    unittest.main()
