"""Tests how the TLS client of the chip checks a server, on this PC without a board: python tests/tls_client_native.py
Real handshakes of firmware/tls/tls_client.c with OpenSSL. Needs a C compiler, openssl, BEARSSL_PATH and MICRO_ECC_PATH."""

import concurrent.futures
import os
from pathlib import Path
import random
import re
import ssl
import subprocess
import tempfile
import time
import unittest

from tls_server import NAME, Authority, Listener, context, key_hash, openssl, showing

ROOT = Path(__file__).resolve().parents[1]
OLD = {"end": "20251231000000Z"}


def setUpModule():
    global folder, program, ca, errors
    folder = tempfile.TemporaryDirectory()
    at, bear, ecc, tls = Path(folder.name), Path(os.environ["BEARSSL_PATH"]), os.environ["MICRO_ECC_PATH"], ROOT / "firmware/tls"
    program = at / "tls_client"
    flags = ["-g", "-O1", "-DBR_USE_UNIX_TIME=0", "-DBR_USE_URANDOM=0", f"-I{bear}/inc", f"-I{bear}/src", f"-I{ecc}", f"-I{tls}", f"-I{ROOT}/firmware/crypto"]
    ours = ["-std=gnu11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-Wno-sign-compare",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=all"]
    # What the ROM of the chip does is BearSSL's here
    jobs = [(f, []) for f in (bear / "src").rglob("*.c") if f.name != "sysrng.c"]
    jobs += [(ROOT / "firmware/crypto/ecc.c", []), *((tls / f, ours) for f in ("tls_client.c", "certificates.c", "ec.c", "hs/curve.c", "rsa.c", "key.c", "aead.c"))]
    jobs += [(ROOT / f, ours) for f in ("firmware/crypto/hash.c", "firmware/crypto/sha256.c", "tests/sha256_blocks.c")]
    jobs += [(ROOT / "firmware/crypto" / f, []) for f in ("crypto_slices.c", "monocypher-ed25519.c")]
    jobs += [(ROOT / "tests/tls_client.c", [*ours, "-o", at / "main.o"])]

    def compile(job):
        source, more = job
        to = at / ("main.o" if source.name == "tls_client.c" and source.parent == ROOT / "tests" else source.stem + ".o")
        subprocess.run(["cc", *flags, *more, "-c", source, "-o", to], check=True)
        return to

    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        objects = list(pool.map(compile, jobs))
    subprocess.run(["cc", "-fsanitize=address,undefined", *objects, "-o", program], check=True)
    errors = {int(n): name for name, n in re.findall(r"#define BR_ERR_(\w+)\s+(\d+)", "".join(
        (bear / "inc" / f).read_text() for f in ("bearssl_ssl.h", "bearssl_x509.h")))}
    errors[0] = "connected"
    ca = Authority(at, "root", "P-256")


def tearDownModule():
    folder.cleanup()


FAULTS = "connected", "PROTOCOL", "DAMAGED", "NAME", "DATE", "TRUST"  # hs_error_t: what the program is told


def told(error):
    """What the program hears of this error of BearSSL"""
    return {"X509_EXPIRED": "DATE", "X509_NOT_TRUSTED": "TRUST", "X509_BAD_SERVER_NAME": "NAME"}.get(error, "DAMAGED")


def drain(c, n):
    c.recv(1)


def listen(files):
    return Listener(drain, context(files))


class Client(unittest.TestCase):
    def setUp(self):
        self.p = subprocess.Popen([program], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.do("root " + ca.root())
        self.do("time %d" % time.time())
        self.at = Path(tempfile.mkdtemp(dir=folder.name))

    def tearDown(self):
        self.p.stdin.close()
        self.assertEqual(self.p.wait(10), 0)
        self.p.stdout.close()

    def do(self, line):
        self.p.stdin.write(line + "\n")
        self.p.stdin.flush()
        return self.p.stdout.readline().split()

    def open(self, server, how="strict", name=NAME):
        """Gives the result, and the fault and hash of each decision"""
        r = self.do("open %d %s %s" % (server.port, name, how))
        return errors.get(int(r[0]), r[0]), [(FAULTS[int(a)], b) for a, b in zip(r[1::2], r[2::2])]

    # ---- Our own check

    def bad(self):
        """Name, server, name that the client wants, and the result that it must have"""
        broken = self.at / "broken.pem"
        good = ca.server()
        der = bytearray(openssl("x509", "-in", good[0], "-outform", "DER"))
        der[-1] ^= 1
        broken.write_bytes(openssl("x509", "-inform", "DER", data=bytes(der)))
        other = Authority(self.at, "other", "P-256")
        twin = Authority(self.at, "twin", "P-256")
        openssl("req", "-x509", "-new", "-key", twin.key, "-out", twin.pem, "-days", 3650, "-subj", "/CN=Test root root",
                "-addext", "basicConstraints=critical,CA:TRUE")
        no_ca = ca.server()
        below = Authority(self.at, "below", "P-256")
        below.pem, below.key = no_ca
        missing = self.at / "missing.pem"
        inner = ca.server(intermediate="P-256")
        missing.write_text(inner[0].read_text().split("-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----\n")
        below_files = below.server()
        below_files[0].write_bytes(below_files[0].read_bytes() + no_ca[0].read_bytes())
        itself, real = Authority.itself, listen(good).port
        return [
            ("wrong name", listen(good), "other.test", "X509_BAD_SERVER_NAME"),
            ("too old", listen(ca.server(**OLD)), NAME, "X509_EXPIRED"),
            ("not valid yet", listen(ca.server(start="20390101000000Z")), NAME, "X509_EXPIRED"),
            ("wrong name, too old", listen(ca.server(**OLD)), "other.test", "X509_BAD_SERVER_NAME"),
            ("unknown root", listen(other.server()), NAME, "X509_NOT_TRUSTED"),
            ("unknown root, too old", listen(other.server(**OLD)), NAME, "X509_NOT_TRUSTED"),
            ("unknown root, not valid yet", listen(other.server(start="20390101000000Z")), NAME, "X509_NOT_TRUSTED"),
            ("key that may not sign", showing(real, ca.server(extensions="keyUsage=critical,keyAgreement")[0]), NAME, "WRONG_KEY_USAGE"),
            ("another root with the same name", listen(twin.server()), NAME, "X509_NOT_TRUSTED"),
            ("another root with the same name, too old", listen(twin.server(**OLD)), NAME, "X509_NOT_TRUSTED"),
            ("signed by itself", listen(itself(self.at / "a")), NAME, "X509_NOT_TRUSTED"),
            ("signed by itself, too old", listen(itself(self.at / "b", **OLD)), NAME, "X509_NOT_TRUSTED"),
            ("signed by itself, for another name", listen(itself(self.at / "c", name="other.test")), NAME, "X509_BAD_SERVER_NAME"),
            ("intermediate is missing", showing(real, missing), NAME, "X509_NOT_TRUSTED"),
            ("signed by another server", listen(below_files), NAME, "X509_NOT_CA"),
            ("signature changed", showing(real, broken), NAME, None),
            ("weak key", showing(real, itself(self.at / "d", "rsa1024")[0]), NAME, None),
            ("a key that we do not know", showing(real, ca.server("P-521")[0]), NAME, None),
        ]

    def test_bad_certificates(self):
        for what, server, name, want in self.bad():
            with self.subTest(what):
                strict, asked = self.open(server, name=name)
                self.assertNotIn(strict, ("connected", "-1"))
                self.assertEqual(asked, [])
                self.assertEqual(strict, want or strict)
                result, asked = self.open(server, "first", name)
                self.assertEqual(result, strict)
                self.assertLessEqual(len(asked), 1)
                for fault, _ in asked:
                    self.assertEqual(fault, "connected" if strict == "WRONG_KEY_USAGE" else told(strict))  # that is looked at later

    def test_damaged_certificates(self):
        """Random bytes of a good one are changed. The program sees the same as our own check, whatever it is"""
        dice, shown, results = random.Random(1), self.at / "shown.pem", set()
        for kind in "P-256", "rsa2048":
            files = ca.server(kind)
            real = listen(files).port
            good = ssl.PEM_cert_to_DER_cert(files[0].read_text())
            for i in range(150):
                der = bytearray(good)
                for _ in range(dice.choice((1, 1, 2, 5))):
                    der[dice.randrange(len(der))] = dice.choice((0, 1, 0x7f, 0x80, 0x82, 0xff, dice.randrange(256)))
                shown.write_text(ssl.DER_cert_to_PEM_cert(bytes(der)))
                server = showing(real, shown)
                strict, _ = self.open(server)
                result, asked = self.open(server, "first")
                self.assertEqual(result, strict, bytes(der).hex())
                self.assertTrue(strict != "connected" or der == good, bytes(der).hex())
                results.add(strict)
        self.assertGreater(len(results), 5, results)

    def test_good_certificates(self):
        for kind, intermediate in (("P-256", None), ("P-384", None), ("rsa2048", None), ("rsa4096", None), ("P-256", "P-384"),
                                   ("rsa2048", "rsa2048")):
            with self.subTest(kind, intermediate=intermediate):
                files = ca.server(kind, intermediate=intermediate)
                pin = key_hash(files[0])
                self.assertEqual(self.open(listen(files)), ("connected", []))
                self.assertEqual(self.open(listen(files), "first"), ("connected", [("connected", pin)]))
                self.assertEqual(self.open(listen(files), "pin " + pin), ("connected", [("connected", pin)]))

    # ---- The program decides

    def test_good_certificate_with_another_key(self):
        files = ca.server()
        self.assertEqual(self.open(listen(files), "pin " + "00" * 32), ("X509_NOT_TRUSTED", [("connected", key_hash(files[0]))]))

    def test_signed_by_itself(self):
        for kind in "P-256", "P-384", "rsa2048":
            files = Authority.itself(self.at / kind, kind)
            pin = key_hash(files[0])
            self.assertEqual(self.open(listen(files), "pin " + pin), ("connected", [("TRUST", pin)]))
            self.assertEqual(self.open(listen(files), "pin " + "00" * 32)[0], "X509_NOT_TRUSTED")

    def test_each_fault_can_be_allowed(self):
        for files, name in (ca.server(**OLD), NAME), (ca.server(), "other.test"), (Authority.itself(self.at / "a", **OLD), NAME):
            self.assertEqual(self.open(listen(files), "pin " + key_hash(files[0]), name)[0], "connected")

    def test_shown_certificate_without_its_key(self):
        """It knows the certificate that we expect, as everybody can, but signs with a key of its own"""
        for mine, theirs in ((ca.server(), ca.server()), (Authority.itself(self.at / "a"), ca.server()),
                             (ca.server("rsa2048"), ca.server("rsa2048"))):
            pin, real = key_hash(mine[0]), listen(theirs)
            self.assertEqual(self.open(listen(mine), "pin " + pin)[0], "connected")
            self.assertEqual(self.open(showing(real.port, theirs[0]), "pin " + key_hash(theirs[0]))[0], "connected")
            result, asked = self.open(showing(real.port, mine[0]), "pin " + pin)
            self.assertEqual(result, "BAD_SIGNATURE")
            self.assertEqual([h for _, h in asked], [pin])

    # ---- Old sessions

    def again(self, server, how, resumed):
        before = server.resumed
        result = self.open(server, how)
        time.sleep(0.05)
        self.assertEqual(server.resumed - before, resumed)
        return result

    def test_session_is_decided_about(self):
        files = ca.server()
        server, pin = listen(files), key_hash(files[0])
        self.assertEqual(self.again(server, "strict", 0), ("connected", []))
        self.assertEqual(self.again(server, "strict", 1), ("connected", []))
        self.assertEqual(self.again(server, "pin " + pin, 1), ("connected", [("connected", pin)]))
        self.assertEqual(self.again(server, "pin " + "00" * 32, 0), ("X509_NOT_TRUSTED", [("connected", pin)] * 2))

    def test_allowed_session_is_not_for_others(self):
        files = Authority.itself(self.at / "a")
        server, pin = listen(files), key_hash(files[0])
        self.assertEqual(self.again(server, "pin " + pin, 0)[0], "connected")
        self.assertEqual(self.again(server, "pin " + pin, 1), ("connected", [("TRUST", pin)]))
        self.assertEqual(self.again(server, "strict", 0), ("X509_NOT_TRUSTED", []))
        self.assertEqual(self.again(server, "first", 0)[0], "X509_NOT_TRUSTED")

    def test_no_session_after_the_end_of_the_certificate(self):
        for end in "20251231000000Z", "19690101000000Z":  # the second one is no Unix time
            files = ca.server(start="19600101000000Z", end=end)
            server, pin = listen(files), key_hash(files[0])
            for _ in range(2):
                self.assertEqual(self.again(server, "pin " + pin, 0), ("connected", [("DATE", pin)]))

    def test_new_key_and_new_hash_at_once(self):
        old, new = ca.server(), ca.server()
        server = listen(old)
        self.assertEqual(self.again(server, "pin " + key_hash(old[0]), 0)[0], "connected")
        server.tls = context(new)
        result, asked = self.again(server, "pin " + key_hash(new[0]), 0)
        self.assertEqual(result, "connected")
        self.assertEqual([h for _, h in asked], [key_hash(old[0]), key_hash(new[0])])


if __name__ == "__main__":
    unittest.main()
