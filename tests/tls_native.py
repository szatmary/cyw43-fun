"""Tests the record layer of firmware/tls on this PC, without a board: python tests/tls_native.py. tls_words.c has the
way from the Pico into the blocks of the chip, tls_pieces.c the way from the received packets to the Pico.

The records come from the Python package cryptography. Needs a C compiler with AddressSanitizer, and BEARSSL_PATH for
the two of tls_tight.c."""

import concurrent.futures
import os
from pathlib import Path
import random
import struct
import subprocess
import tempfile
import threading
import unittest

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

ROOT = Path(__file__).resolve().parents[1]
ALERT, HANDSHAKE, DATA = 21, 22, 23
CHANGE = 20
# Alerts, as in firmware/tls/hs/fault.h, and TLS_THEIRS
UNEXPECTED, BAD_MAC, TOO_LONG, BAD_LENGTH, BAD_VERSION, FATAL_ALERT = 10, 20, 22, 50, 70, 256
PLAIN, TLS_12, TLS_13 = range(3)  # tls_form_t
WHOLE = 1 << 20


def setUpModule():
    global folder, program, words, pieces
    folder = tempfile.TemporaryDirectory()
    program, words, pieces = (Path(folder.name) / f for f in ("tls_native", "tls_words", "tls_pieces"))
    pieces.mkdir()
    bear, firmware = Path(os.environ["BEARSSL_PATH"]), ROOT / "firmware"
    flags = ["-g", "-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=all", f"-I{bear}/inc", f"-I{bear}/src",
             f"-I{firmware}/tls", f"-I{firmware}/tls/hs", f"-I{firmware}/crypto"]
    strict = ["-std=gnu11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter"]
    ours = [ROOT / "tests/tls_native.c", firmware / "tls/tls_record.c"]
    tight = [*strict, "-Wno-sign-compare", "-Wno-missing-field-initializers", "-Wno-unused-function", "-Wno-unused-variable",
             "-Wno-pointer-to-int-cast", "-DTIP_ASKERS=2", "-DTIP_SHARE_PARTS=2", "-DCYW_NET_TIGHT", "-DCYW_NET_TLS",
             f"-I{ROOT}/pico/sockets", f"-I{firmware}/ip",
             *(f"-I{ROOT}/tests/{f}" for f in ("tls/pc", "tcpip/chip", "pc"))]
    sealed = [ROOT / "tests/tls_words.c", ROOT / "pico/sockets/places.c", ROOT / "pico/tls/tls_put.c", firmware / "ip/pool.c"]
    theirs = [firmware / "tls/aead.c", firmware / "crypto/monocypher.c", *(bear / "src" / f for f in (
        "symcipher/aes_big_ctr.c", "symcipher/aes_big_enc.c", "symcipher/aes_common.c", "symcipher/chacha20_ct.c",
        "codec/enc32be.c", "codec/dec32be.c", "codec/enc64be.c", "codec/enc64le.c"))]

    def compile(job):
        source, more = job
        to = Path(folder.name) / (Path(source).stem + ".o")
        subprocess.run(["cc", *flags, *more, "-c", source, "-o", to], check=True)
        return to

    with concurrent.futures.ThreadPoolExecutor() as pool:
        main, record, *objects = pool.map(compile, [(f, strict) for f in ours] + [(f, tight) for f in sealed] +
                                          [(f, []) for f in theirs])
    both = [record, *objects[len(sealed):]]
    received = [*flags, *tight, ROOT / "tests/tls_pieces.c", firmware / "ip/pool.c"]
    for to, more in ((program, [main]), (words, objects[:len(sealed)]), (pieces / "short", received),
                     (pieces / "long", ["-DTIP_RECORD=13", "-DTIP_BLOCKS=48", *received]),
                     # Four connections: with memory for one record that all share, and for a record each
                     (pieces / "four_share", ["-DCONNECTIONS=4", "-DTIP_RECORD=13", "-DTIP_BLOCKS=48", *received]),
                     (pieces / "four", ["-DCONNECTIONS=4", "-DSETS=4", "-DTIP_RECORD=13", "-DTIP_BLOCKS=120", *received])):
        subprocess.run(["cc", "-fsanitize=address,undefined", *both, *more, "-o", to], check=True)


def tearDownModule():
    folder.cleanup()


class Keys:
    """One direction of a connection: TLS 1.2 as in RFC 5288 and RFC 7905, TLS 1.3 as in RFC 8446, 5.2"""

    def __init__(k, kind, rng, form=TLS_12):
        k.form, k.gcm = form, kind != "chacha"
        k.key = rng.randbytes(16 if kind == "aes128" else 32)
        k.iv = rng.randbytes(4 if k.gcm and form == TLS_12 else 12)
        k.cipher = (AESGCM if k.gcm else ChaCha20Poly1305)(k.key)
        k.around = 24 if k.gcm and form == TLS_12 else 16  # of the text in a record
        k.rng = rng

    def nonce(k, number, explicit):
        return k.iv + explicit if len(k.iv) == 4 else bytes(a ^ b for a, b in zip(k.iv, struct.pack(">IQ", 0, number)))

    def record(k, number, text, kind=DATA, version=0x0303, zeros=0):
        if k.form == TLS_13:
            inner = text + bytes([kind]) + bytes(zeros)
            head = struct.pack(">BHH", DATA, version, len(inner) + 16)
            return head + k.cipher.encrypt(k.nonce(number, b""), inner, struct.pack(">BHH", DATA, 0x0303, len(inner) + 16))
        explicit = k.rng.randbytes(8) if k.gcm else b""
        aad = struct.pack(">QBHH", number, kind, 0x0303, len(text))
        body = explicit + k.cipher.encrypt(k.nonce(number, explicit), text, aad)
        return struct.pack(">BHH", kind, version, len(body)) + body

    def open(k, number, record):
        kind, version, size = struct.unpack(">BHH", record[:5])
        assert size == len(record) - 5 and version == 0x0303
        if k.form == TLS_13:
            inner = k.cipher.decrypt(k.nonce(number, b""), record[5:], record[:5])
            assert kind == DATA and inner[-1] == DATA
            return inner[:-1]
        cut = 13 if k.gcm else 5
        aad = struct.pack(">QBHH", number, kind, version, len(record) - cut - 16)
        return k.cipher.decrypt(k.nonce(number, record[5:cut]), record[cut:], aad)


def plain(text, kind=HANDSHAKE, version=0x0303):
    return struct.pack(">BHH", kind, version, len(text)) + text


class Answer:
    pass


class Case(unittest.TestCase):
    kinds = "aes128", "aes256", "chacha"

    def setUp(self):
        self.p = subprocess.Popen([program], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.rng = random.Random(1)

    def tearDown(self):
        self.p.stdin.close()
        self.assertEqual(self.p.wait(), 0)
        self.p.stdout.close()

    def read(self, k, data, first=WHOLE, then=WHOLE, room=WHOLE, shaking=False):
        """k: None = before there are keys"""
        k = k or Keys("chacha", self.rng, PLAIN)
        job = struct.pack("<IIII32s12sIIII", k.form, shaking, k.gcm, len(k.key), k.key, k.iv, len(data), first, then, room) + data
        writer = threading.Thread(target=lambda: (self.p.stdin.write(job), self.p.stdin.flush()))
        writer.start()
        a = Answer()
        a.error, a.goodbyes, a.asked, a.given, a.sure, a.sealed, a.handshake, a.changes = struct.unpack("<iIIIIIII", self.p.stdout.read(32))
        a.text = self.p.stdout.read(a.sure)
        a.own = self.p.stdout.read(a.sealed)
        writer.join()
        return a

    def good(self, k, data, text, **how):
        a = self.read(k, data, **how)
        self.assertEqual((a.error, a.text == text, a.given), (0, True, len(text)), how)
        return a

    def each(self, forms=(TLS_12, TLS_13)):
        return [Keys(kind, self.rng, form) for form in forms for kind in self.kinds]


class Together(unittest.TestCase):
    def test_pico_writes_while_the_chip_seals(self):
        """With CYW_NET_TIGHT: a word of 4 bytes may not belong to both"""
        p = subprocess.run([words], capture_output=True, text=True)
        self.assertEqual((p.returncode, p.stdout), (0, "ok\n"), p.stderr)

    def test_records_in_packets(self):
        """With CYW_NET_TIGHT: two or four connections, segments of any size, and records that somebody has changed"""
        for name in "short", "long", "four_share", "four":  # up to 4096 bytes, and with memory for 16 KB
            for seed in range(1, 9):
                p = subprocess.run([pieces / name, "300", str(seed)], capture_output=True, text=True, timeout=60)
                self.assertEqual(p.returncode, 0, "%s, seed %d: %s" % (name, seed, p.stderr))


class Good(Case):
    def test_lengths(self):
        for k in self.each():
            for n in [*range(400), *range(16384 - 70, 16385)]:
                text = self.rng.randbytes(n)
                a = self.good(k, k.record(0, text), text, first=self.rng.randrange(1, n + 50), then=self.rng.randrange(1, n + 50))
                self.assertEqual(k.open(0, a.own), text)

    def test_cut_everywhere(self):
        for k in self.each():
            text = self.rng.randbytes(150)
            data = k.record(0, text[:137]) + k.record(1, b"") + k.record(2, text[137:], zeros=k.form == TLS_13 and 40)
            for first in range(1, len(data)):
                self.good(k, data, text, first=first)
            for size in range(1, 150):
                self.good(k, data, text, first=size, then=size)
                self.good(k, data, text, room=size)

    def test_many_records(self):
        for k in self.each():
            parts = [self.rng.randbytes(self.rng.choice([0, 1, 15, 16, 17, 64, 1000, 5000])) for _ in range(300)]
            data = b"".join(k.record(i, p) for i, p in enumerate(parts))
            for size in 1, 7, 1460, WHOLE:
                self.good(k, data, b"".join(parts), first=size, then=size, room=self.rng.choice([1000, 4096]))


class Control(Case):
    def test_alerts(self):
        for k in self.each():
            a = self.read(k, k.record(0, b"abc") + k.record(1, b"\1\0", ALERT))
            self.assertEqual((a.error, a.goodbyes, a.text), (0, 1, b"abc"))
            a = self.read(k, k.record(0, b"\1\x5a", ALERT) + k.record(1, b"abc"))
            self.assertEqual((a.error, a.goodbyes, a.text), (0, 0, b"abc"))  # a warning
            a = self.read(k, k.record(0, b"\2\x28", ALERT) + k.record(1, b"abc"))
            self.assertEqual((a.error, a.text), (FATAL_ALERT + 0x28, b""))
            self.assertEqual(self.read(k, k.record(0, b"\1", ALERT)).error, UNEXPECTED)
            a = self.read(k, k.record(0, b"\1\x28", ALERT) + k.record(1, b"abc"))  # only TLS 1.2 has warnings
            self.assertEqual((a.error, a.text), (0, b"abc") if k.form == TLS_12 else (FATAL_ALERT + 0x28, b""))
            forged = bytearray(k.record(0, b"\1\0", ALERT))
            forged[-1] ^= 1
            a = self.read(k, bytes(forged))
            self.assertEqual((a.error, a.goodbyes), (BAD_MAC, 0))

    def test_handshakes(self):
        for k in self.each([TLS_12]):  # a server may ask for a new handshake, and nothing else
            a = self.read(k, k.record(0, b"abc") + k.record(1, bytes(4), HANDSHAKE) + k.record(2, b"def"), first=3, then=3)
            self.assertEqual((a.error, a.asked, a.text), (0, 1, b"abcdef"))
            for what in b"\1\0\0\0", bytes(3), bytes(5):
                self.assertEqual(self.read(k, k.record(0, what, HANDSHAKE)).error, UNEXPECTED)
            self.assertEqual(self.read(k, k.record(0, bytes(17), HANDSHAKE)).error, TOO_LONG)
        for k in self.each([TLS_13]):  # tickets and new keys: the caller gets them, whatever they are
            message = self.rng.randbytes(300)
            data = k.record(0, b"abc") + k.record(1, message[:299], HANDSHAKE, zeros=9) + k.record(2, message[299:], HANDSHAKE) + k.record(3, b"def")
            for size in 1, 3, 100, WHOLE:
                a = self.read(k, data, first=size, then=size)
                self.assertEqual((a.error, a.asked, a.handshake, a.text), (0, 0, 300, b"abcdef"))
            self.assertEqual(self.read(k, k.record(0, b"", HANDSHAKE)).error, UNEXPECTED)

    def test_other_records(self):
        for k in self.each():
            for kind in 0, 20, 24, 255:
                self.assertEqual(self.read(k, k.record(0, b"\1", kind)).error, UNEXPECTED)
                self.assertEqual(self.read(k, plain(b"\1", kind)).error, UNEXPECTED)  # without its keys
            self.assertEqual(self.read(k, k.record(0, bytes(17), ALERT)).error, TOO_LONG)
            for version in 0x0301, 0x0302, 0x0304, 0:
                self.assertEqual(self.read(k, k.record(0, b"abc", version=version)).error, BAD_VERSION)

    def test_padding(self):
        """TLS 1.3: zeros after the type, which nobody gets; and a record needs a type"""
        for k in self.each([TLS_13]):
            parts = [self.rng.randbytes(self.rng.choice([0, 1, 30, 2000])) + b"x" for _ in range(40)]
            data = b"".join(k.record(i, p, zeros=self.rng.choice([0, 1, 16, 255])) for i, p in enumerate(parts))
            for size in 1, 19, WHOLE:
                self.good(k, data, b"".join(parts), first=size, then=size, room=self.rng.choice([5, 1000, WHOLE]))
            self.good(k, k.record(0, bytes(50)) + k.record(1, b"", zeros=3), bytes(50))  # zeros that are text
            self.good(k, k.record(0, bytes(16384)), bytes(16384))
            self.good(k, k.record(0, bytes(16384), zeros=255), bytes(16384))
            self.assertEqual(self.read(k, k.record(0, bytes(16385))).error, TOO_LONG)
            record = k.cipher.encrypt(k.nonce(0, b""), bytes(20), struct.pack(">BHH", DATA, 0x0303, 36))
            self.assertEqual(self.read(k, struct.pack(">BHH", DATA, 0x0303, 36) + record).error, UNEXPECTED)


class Handshake(Case):
    """While one goes on: its messages are for the caller"""

    def test_before_the_keys(self):
        message = self.rng.randbytes(5000)
        data = plain(message[:1], version=0x0301) + plain(message[1:]) + plain(b"\1", CHANGE)
        for size in 1, 4, 7, 1460, WHOLE:
            a = self.read(None, data, first=size, then=size, shaking=True)
            self.assertEqual((a.error, a.handshake, a.changes, a.given), (0, 5000, 1, 0))
        self.assertEqual(self.read(None, plain(b"\1\0", ALERT), shaking=True).goodbyes, 1)
        self.assertEqual(self.read(None, plain(b"\2\x28", ALERT), shaking=True).error, FATAL_ALERT + 0x28)
        for bad, error in ((plain(b"abc", DATA), UNEXPECTED), (plain(b"\2", CHANGE), UNEXPECTED), (plain(b"\1\1", CHANGE), UNEXPECTED),
                           (plain(b""), BAD_LENGTH), (plain(bytes(16385)), TOO_LONG), (plain(b"abc", version=0x0201), BAD_VERSION),
                           (plain(b"abc", 24), UNEXPECTED)):
            self.assertEqual(self.read(None, bad + bytes(20000), shaking=True).error, error, bad[:8])

    def test_with_keys(self):
        for k in self.each():
            message = self.rng.randbytes(9000)
            a = self.read(k, k.record(0, message[:8000], HANDSHAKE) + k.record(1, message[8000:], HANDSHAKE), first=33, then=33, shaking=True)
            self.assertEqual((a.error, a.handshake, a.asked, a.given), (0, 9000, 0, 0))
            self.assertEqual(self.read(k, k.record(0, b"", HANDSHAKE), shaking=True).error, UNEXPECTED)
            # Servers send a ChangeCipherSpec that means nothing with TLS 1.3, and only while the handshake goes on
            a = self.read(k, plain(b"\1", CHANGE) + k.record(0, b"abc"), shaking=True)
            self.assertEqual((a.error, a.changes, a.text), (0, 1, b"abc") if k.form == TLS_13 else (UNEXPECTED, 0, b""))
            self.assertEqual(self.read(k, plain(b"\1", CHANGE) + k.record(0, b"abc")).error, UNEXPECTED)


class Forged(Case):
    def refused(self, k, data, genuine, errors=(BAD_MAC,)):
        a = self.read(k, data, first=self.rng.randrange(1, 100), then=self.rng.randrange(1, 100))
        self.assertIn(a.error, errors)
        self.assertEqual(a.text, genuine)

    def test_every_byte(self):
        for k in self.each():
            before = k.record(0, b"genuine")
            for n in 0, 1, 16, 100:
                record = k.record(1, self.rng.randbytes(n)) + k.record(2, self.rng.randbytes(60))
                for at in range(len(k.record(1, bytes(n)))):
                    changed = bytearray(record)
                    changed[at] ^= 1 << self.rng.randrange(8)
                    # A changed length can also make it wait for more, and a changed type can make the text an alert
                    a = self.read(k, before + bytes(changed))
                    self.assertEqual(a.text, b"genuine")
                    if not 3 <= at < 5:
                        self.assertIn(a.error, (BAD_MAC,) if at >= 5 else (BAD_MAC, BAD_VERSION, UNEXPECTED, BAD_LENGTH, TOO_LONG))

    def test_lengths(self):
        for k in self.each():
            least = k.around + (k.form == TLS_13)  # it has a type at least
            most = 16384 + k.around + (256 if k.form == TLS_13 else 0)
            for size, error in [*((n, BAD_LENGTH) for n in range(least)), (most + 1, TOO_LONG), (65535, TOO_LONG)]:
                self.refused(k, k.record(0, b"genuine") + struct.pack(">BHH", DATA, 0x0303, size) + bytes(70000), b"genuine", (error,))
            self.refused(k, struct.pack(">BHH", DATA, 0x0303, most) + bytes(70000), b"")

    def test_order(self):
        for k in self.each():
            r = [k.record(i, bytes([65 + i]) * 50) for i in range(4)]
            self.refused(k, r[0] + r[0], b"A" * 50)             # again
            self.refused(k, r[0] + r[2] + r[3], b"A" * 50)      # one is missing
            self.refused(k, r[0] + r[2] + r[1], b"A" * 50)      # in another order
            self.refused(k, r[0] + r[1][:-10] + r[2], b"A" * 50)  # an end is missing
            other = Keys("aes256" if k.gcm else "chacha", self.rng, k.form)
            self.refused(k, r[0] + other.record(1, b"B" * 50), b"A" * 50)  # with other keys

    def test_random(self):
        for k in self.each():
            for _ in range(1500):
                data = self.rng.randbytes(self.rng.randrange(1, 300))
                if self.rng.randrange(4):  # a header that is taken
                    data = struct.pack(">BHH", self.rng.choice([ALERT, HANDSHAKE, DATA]), 0x0303, self.rng.randrange(60)) + data
                self.assertEqual(self.read(k, data, first=self.rng.randrange(1, 300), then=self.rng.randrange(1, 300)).text, b"")


class Sealed(Case):
    def test_forged_record_of_ours(self):  # the tests above would also pass if open() took everything
        k = Keys("aes128", self.rng)
        own = bytearray(self.good(k, k.record(0, b"abc"), b"abc").own)
        own[-1] ^= 1
        self.assertRaises(InvalidTag, k.open, 0, bytes(own))


if __name__ == "__main__":
    unittest.main()
