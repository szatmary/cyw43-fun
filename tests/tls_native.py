"""Tests the record layer of firmware/tls on this PC, without a board: python tests/tls_native.py. tls_words.c has the
way from the Pico into the blocks of the chip, tls_pieces.c the way from the received packets to the Pico.

The records come from the Python package cryptography. Needs a C compiler with AddressSanitizer, and BEARSSL_PATH."""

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
BAD_VERSION, BAD_LENGTH, BAD_MAC, UNEXPECTED, FATAL_ALERT = 4, 5, 7, 10, 256  # BR_ERR_... of BearSSL
WHOLE = 1 << 20


def setUpModule():
    global folder, program, words, pieces
    folder = tempfile.TemporaryDirectory()
    program, words, pieces = (Path(folder.name) / f for f in ("tls_native", "tls_words", "tls_pieces"))
    pieces.mkdir()
    bear, firmware = Path(os.environ["BEARSSL_PATH"]), ROOT / "firmware"
    flags = ["-g", "-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=all", f"-I{bear}/inc", f"-I{bear}/src",
             f"-I{firmware}/tls", f"-I{firmware}/crypto"]
    strict = ["-std=gnu11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter"]
    ours = [ROOT / "tests/tls_native.c", firmware / "tls/tls_record.c"]
    tight = [*strict, "-Wno-sign-compare", "-Wno-missing-field-initializers", "-Wno-unused-function", "-Wno-unused-variable",
             "-Wno-pointer-to-int-cast", "-DTIP_ASKERS=2", "-DTIP_SHARE_PARTS=2", "-DCYW_NET_TIGHT", "-DCYW_NET_TLS",
             f"-I{ROOT}/pico/sockets", f"-I{firmware}/ip",
             *(f"-I{ROOT}/tests/{f}" for f in ("tls/pc", "tcpip/chip", "pc"))]
    sealed = [ROOT / "tests/tls_words.c", ROOT / "pico/sockets/places.c", ROOT / "pico/tls/tls_put.c", firmware / "ip/pool.c"]
    theirs = [firmware / "tls/aead.c", firmware / "crypto/monocypher.c", *(bear / "src" / f for f in (
        "ssl/ssl_rec_gcm.c", "ssl/ssl_rec_chapol.c", "symcipher/aes_big_ctr.c", "symcipher/aes_big_enc.c",
        "symcipher/aes_common.c", "symcipher/chacha20_ct.c", "symcipher/poly1305_ctmul.c", "hash/ghash_ctmul.c",
        "codec/enc32be.c", "codec/dec32be.c"))]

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
                     (pieces / "least", ["-DTIP_RECORD=13", "-DTIP_BLOCKS=TIP_BLOCKS_LEAST", *received]),
                     # Four connections: with memory for one record that all share, and for a record each
                     (pieces / "four_share", ["-DCONNECTIONS=4", "-DTIP_RECORD=13", "-DTIP_BLOCKS=48", *received]),
                     (pieces / "four", ["-DCONNECTIONS=4", "-DSETS=4", "-DTIP_RECORD=13", "-DTIP_BLOCKS=(TIP_BLOCKS_LEAST+6*TIP_RECORD)", *received])):
        subprocess.run(["cc", "-fsanitize=address,undefined", *both, *more, "-o", to], check=True)


def tearDownModule():
    folder.cleanup()


class Keys:
    """One direction of a connection, as in RFC 5288 and RFC 7905"""

    def __init__(k, kind, rng):
        k.gcm = kind != "chacha"
        k.key = rng.randbytes(16 if kind == "aes128" else 32)
        k.iv = rng.randbytes(4 if k.gcm else 12)
        k.cipher = (AESGCM if k.gcm else ChaCha20Poly1305)(k.key)
        k.rng = rng

    def nonce(k, number, explicit):
        return k.iv + explicit if k.gcm else bytes(a ^ b for a, b in zip(k.iv, struct.pack(">IQ", 0, number)))

    def record(k, number, text, kind=DATA, version=0x0303):
        explicit = k.rng.randbytes(8) if k.gcm else b""
        aad = struct.pack(">QBHH", number, kind, 0x0303, len(text))
        body = explicit + k.cipher.encrypt(k.nonce(number, explicit), text, aad)
        return struct.pack(">BHH", kind, version, len(body)) + body

    def open(k, number, record):
        kind, version, size = struct.unpack(">BHH", record[:5])
        assert size == len(record) - 5 and version == 0x0303
        cut = 13 if k.gcm else 5
        aad = struct.pack(">QBHH", number, kind, version, len(record) - cut - 16)
        return k.cipher.decrypt(k.nonce(number, record[5:cut]), record[cut:], aad)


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

    def read(self, k, data, first=WHOLE, then=WHOLE, room=WHOLE):
        job = struct.pack("<II32s12sIIII", k.gcm, len(k.key), k.key, k.iv, len(data), first, then, room) + data
        writer = threading.Thread(target=lambda: (self.p.stdin.write(job), self.p.stdin.flush()))
        writer.start()
        a = Answer()
        a.error, a.goodbyes, a.asked, a.given, a.sure, a.sealed = struct.unpack("<iIIIII", self.p.stdout.read(24))
        a.text = self.p.stdout.read(a.sure)
        a.own = self.p.stdout.read(a.sealed)
        writer.join()
        return a

    def good(self, k, data, text, **how):
        a = self.read(k, data, **how)
        self.assertEqual((a.error, a.text == text, a.given), (0, True, len(text)), how)
        return a

    def each(self):
        return [Keys(kind, self.rng) for kind in self.kinds]


class Together(unittest.TestCase):
    def test_pico_writes_while_the_chip_seals(self):
        """With CYW_NET_TIGHT: a word of 4 bytes may not belong to both"""
        p = subprocess.run([words], capture_output=True, text=True)
        self.assertEqual((p.returncode, p.stdout), (0, "ok\n"), p.stderr)

    def test_records_in_packets(self):
        """With CYW_NET_TIGHT: two or four connections, segments of any size, and records that somebody has changed"""
        for name in "short", "long", "least", "four_share", "four":  # up to 4096 bytes, and with memory for 16 KB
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
            data = k.record(0, text[:137]) + k.record(1, b"") + k.record(2, text[137:])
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
            forged = bytearray(k.record(0, b"\1\0", ALERT))
            forged[-1] ^= 1
            a = self.read(k, bytes(forged))
            self.assertEqual((a.error, a.goodbyes), (BAD_MAC, 0))

    def test_handshakes(self):
        for k in self.each():
            a = self.read(k, k.record(0, b"abc") + k.record(1, bytes(4), HANDSHAKE) + k.record(2, b"def"), first=3, then=3)
            self.assertEqual((a.error, a.asked, a.text), (0, 1, b"abcdef"))
            for what in b"\1\0\0\0", bytes(3), bytes(5):
                self.assertEqual(self.read(k, k.record(0, what, HANDSHAKE)).error, UNEXPECTED)

    def test_other_records(self):
        for k in self.each():
            for kind in 0, 20, 24, 255:
                self.assertEqual(self.read(k, k.record(0, b"\1", kind)).error, UNEXPECTED)
            for kind in ALERT, HANDSHAKE:
                self.assertEqual(self.read(k, k.record(0, bytes(17), kind)).error, BAD_LENGTH)
            for version in 0x0301, 0x0302, 0x0304, 0:
                self.assertEqual(self.read(k, k.record(0, b"abc", version=version)).error, BAD_VERSION)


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
                        self.assertIn(a.error, (BAD_MAC,) if at >= 5 else (BAD_MAC, BAD_VERSION, UNEXPECTED, BAD_LENGTH))

    def test_lengths(self):
        for k in self.each():
            around = 24 if k.gcm else 16
            for size in [*range(around), 16384 + around + 1, 65535]:
                self.refused(k, k.record(0, b"genuine") + struct.pack(">BHH", DATA, 0x0303, size) + bytes(70000), b"genuine", (BAD_LENGTH,))
            self.refused(k, struct.pack(">BHH", DATA, 0x0303, 16384 + around) + bytes(70000), b"")

    def test_order(self):
        for k in self.each():
            r = [k.record(i, bytes([65 + i]) * 50) for i in range(4)]
            self.refused(k, r[0] + r[0], b"A" * 50)             # again
            self.refused(k, r[0] + r[2] + r[3], b"A" * 50)      # one is missing
            self.refused(k, r[0] + r[2] + r[1], b"A" * 50)      # in another order
            self.refused(k, r[0] + r[1][:-10] + r[2], b"A" * 50)  # an end is missing
            other = Keys("aes256" if k.gcm else "chacha", self.rng)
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
