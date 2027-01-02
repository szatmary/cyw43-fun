"""Tests the check of certificates that runs on the Pico, pico/tls/x509.c, on this PC without a board: python tests/x509_native.py
The certificates are made here with openssl. Needs a C compiler, openssl and MICRO_ECC_PATH."""

import os
from pathlib import Path
import random
import ssl
import subprocess
import tempfile
import time
import unittest

from tls_server import NAME, Authority, key_hash, openssl

ROOT = Path(__file__).resolve().parents[1]
OLD = {"end": "20251231000000Z"}
FAULTS = "fine", "DAMAGED", "NAME", "TRUST", "DATE"  # x509_fault_t
OURS = ["pico/tls/x509.c", "firmware/tls/spki.c", "firmware/tls/key.c", "firmware/tls/rsa.c", "firmware/crypto/hash.c",
        "firmware/crypto/sha256.c", "tests/sha256_blocks.c", "tests/x509_native.c"]
OTHERS = ["firmware/crypto/ecc.c", "firmware/crypto/monocypher.c", "firmware/crypto/monocypher-ed25519.c"]
CA = "basicConstraints=critical,CA:TRUE\n"


def build(at, more=()):
    include = [f"-I{ROOT}/pico/tls", f"-I{ROOT}/firmware/tls", f"-I{ROOT}/firmware/crypto", "-I" + os.environ["MICRO_ECC_PATH"]]
    strict = ["-std=gnu11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-Wno-sign-compare",
              "-fsanitize=address,undefined", "-fno-sanitize-recover=all"]
    objects = []
    for source in OURS + OTHERS:
        objects.append(at / (Path(source).stem + ".o"))
        subprocess.run(["cc", "-g", "-O1", *include, *(strict if source in OURS else []), *more, "-c", ROOT / source, "-o", objects[-1]],
                       check=True)
    subprocess.run(["cc", "-fsanitize=address,undefined", *objects, "-o", at / "x509"], check=True)
    return at / "x509"


def setUpModule():
    global folder, program, ca
    folder = tempfile.TemporaryDirectory()
    program = build(Path(folder.name))
    ca = Authority(Path(folder.name), "root", "P-256")


def tearDownModule():
    folder.cleanup()


def ders(chain):
    """The certificates of a file in PEM"""
    end = "-----END CERTIFICATE-----"
    return [ssl.PEM_cert_to_DER_cert(c.strip() + "\n" + end) for c in Path(chain).read_text().split(end)[:-1]]


class Below(Authority):
    """An authority that another one has signed, with any extensions"""

    def __init__(c, above, name, extensions=CA + "keyUsage=critical,keyCertSign\n", start="20250101000000Z", end="20400101000000Z"):
        c.folder, c.name, c.serial = above.folder, name, 0
        c.pem, c.key, ext = c.folder / (name + ".pem"), c.folder / (name + ".key"), c.folder / (name + ".ext")
        c.make_key(c.key, "P-256")
        ext.write_text(extensions)
        request = openssl("req", "-new", "-key", c.key, "-subj", "/CN=Test authority " + name)
        openssl("x509", "-req", "-CA", above.pem, "-CAkey", above.key, "-not_before", start, "-not_after", end, "-extfile", ext,
                "-out", c.pem, data=request)


class Check(unittest.TestCase):
    def setUp(self):
        self.p = subprocess.Popen([program], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.do("root " + ca.root())
        self.do("time %d" % time.time())
        self.at = Path(tempfile.mkdtemp(dir=folder.name))
        self.files = 0

    def tearDown(self):
        self.p.stdin.close()
        self.assertEqual(self.p.wait(10), 0)
        self.p.stdout.close()

    def do(self, line):
        self.p.stdin.write(line + "\n")
        self.p.stdin.flush()
        return self.p.stdout.readline().split()

    def check(self, certificates, name=NAME, piece=100000):
        """Of certificates in DER: the fault, the hash of the server's key, the end of the dates, signatures checked"""
        paths = []
        for der in certificates:
            self.files += 1
            paths.append(self.at / ("%d.der" % self.files))
            paths[-1].write_bytes(der)
        r = self.do("check %s %d %s" % (name, piece, " ".join(map(str, paths))))
        for path in paths:
            path.unlink()
        return FAULTS[int(r[0])], r[1], int(r[2]), int(r[3])

    def fault(self, chain, name=NAME):
        return self.check(chain if isinstance(chain, list) else ders(chain), name)[0]

    def signed(self, extensions, subject="/CN=server", more=()):
        """A certificate of the root with nothing but these extensions"""
        chain, ext = self.at / "c.pem", self.at / "c.ext"
        ext.write_text(extensions)
        request = openssl("req", "-new", "-key", ca.key, "-subj", subject)
        openssl("x509", "-req", "-CA", ca.pem, "-CAkey", ca.key, "-not_before", "20250101000000Z", "-not_after", "20400101000000Z",
                "-extfile", ext, "-out", chain, *more, data=request)
        return chain

    # ---- Good ones

    def test_good(self):
        for kind, intermediate in (("P-256", None), ("P-384", None), ("rsa2048", None), ("rsa4096", None), ("P-256", "P-384"),
                                   ("rsa2048", "rsa2048"), ("P-384", "rsa4096")):
            with self.subTest(kind, intermediate=intermediate):
                files = ca.server(kind, intermediate=intermediate)
                fault, key, until, checks = self.check(ders(files[0]))
                self.assertEqual((fault, key, checks), ("fine", key_hash(files[0]), 2 if intermediate else 1))
                self.assertEqual(until, 2208988800)  # 2040

    def test_pieces(self):
        """However the bytes arrive, the result is the same"""
        chain = ders(ca.server("rsa2048", intermediate="P-384")[0])
        whole = self.check(chain)
        self.assertEqual(whole[0], "fine")
        for piece in 1, 2, 3, 7, 64, 500:
            self.assertEqual(self.check(chain, piece=piece), whole, piece)

    def test_hashes(self):
        for kind in "P-256", "P-384", "rsa2048":
            a = Authority(self.at, "h" + kind, kind)
            self.do("root " + a.root())
            for hash in "-sha256", "-sha384", "-sha512":
                chain = self.at / "c.pem"
                (self.at / "e").write_text("subjectAltName=DNS:" + NAME)
                openssl("x509", "-req", "-CA", a.pem, "-CAkey", a.key, "-not_before", "20250101000000Z", "-not_after",
                        "20400101000000Z", "-extfile", self.at / "e", "-out", chain, hash,
                        data=openssl("req", "-new", "-key", a.key, "-subj", "/CN=server"))
                self.assertEqual(self.fault(chain), "fine", kind + hash)
        self.assertEqual(self.fault(self.signed("subjectAltName=DNS:" + NAME, more=["-sha1"])), "DAMAGED")

    def test_root_comes_too(self):
        chain = ders(ca.server(intermediate="P-256")[0]) + ders(ca.pem)
        self.assertEqual(self.check(chain)[0], "fine")

    def test_others_between(self):
        """One that is not the issuer is passed over, also if it is no certificate at all"""
        leaf, inner = ders(ca.server(intermediate="P-256")[0])
        stranger = ders(Authority(self.at, "stranger", "P-256").pem)[0]
        self.assertEqual(self.fault([leaf, stranger, inner]), "fine")
        self.assertEqual(self.fault([leaf, leaf, inner]), "fine")
        self.assertEqual(self.fault([leaf, inner, b"\x00" * 50]), "fine")
        self.assertEqual(self.fault([stranger, leaf, inner]), "DAMAGED")  # the first one is the server's: its key may not sign

    def test_names(self):
        for names, wanted, right in (
            ("a.test,board.test", NAME, True), ("BOARD.Test", NAME, True), (NAME, "Board.TEST", True),
            ("*.test", NAME, True), ("*.test", "a.board.test", False), ("*.test", "test", False), ("*.test", ".test", False),
            ("*.board.test", NAME, False), ("b*.test", NAME, False), ("*", NAME, False), ("board.*", NAME, False),
            ("board.test.x", NAME, False), ("xboard.test", NAME, False), ("oard.test", NAME, False), ("board.tes", NAME, False),
            ("*.b.test", "a.b.test", True), ("*.b.test", "a.c.test", False),
        ):
            chain = self.signed("subjectAltName=DNS:" + names.replace(",", ",DNS:"))
            self.assertEqual(self.fault(chain, wanted), "fine" if right else "NAME", (names, wanted))

    def test_only_names_of_servers_count(self):
        self.assertEqual(self.fault(self.signed("basicConstraints=CA:FALSE", subject="/CN=" + NAME)), "NAME")
        others = "subjectAltName=IP:10.0.0.1,email:a@board.test,URI:https://board.test"
        self.assertEqual(self.fault(self.signed(others, subject="/CN=" + NAME)), "NAME")

    def test_name_with_a_zero(self):
        """A name that C would read as ours"""
        good = ders(ca.server(name="board.test.evil.x")[0])[0]
        at = good.index(b"board.test.evil.x")
        forged = good[: at + 10] + b"\x00" + good[at + 11 :]
        self.assertEqual(self.check([forged])[0], "NAME")  # the name is looked at before the signature is

    # ---- Faults

    def test_wrong(self):
        good = ca.server()
        other = Authority(self.at, "other", "P-256")
        twin = Authority(self.at, "twin", "P-256")
        openssl("req", "-x509", "-new", "-key", twin.key, "-out", twin.pem, "-days", 3650, "-subj", "/CN=Test root root",
                "-addext", "basicConstraints=critical,CA:TRUE")
        no_ca = ca.server()
        below = Authority(self.at, "below", "P-256")
        below.pem, below.key = no_ca
        below_files = below.server()
        below_files[0].write_bytes(below_files[0].read_bytes() + no_ca[0].read_bytes())
        inner = ders(ca.server(intermediate="P-256")[0])
        itself = Authority.itself
        for what, chain, name, want in (
            ("wrong name", good[0], "other.test", "NAME"),
            ("too old", ca.server(**OLD)[0], NAME, "DATE"),
            ("not valid yet", ca.server(start="20390101000000Z")[0], NAME, "DATE"),
            ("wrong name, too old", ca.server(**OLD)[0], "other.test", "NAME"),
            ("unknown root", other.server()[0], NAME, "TRUST"),
            ("unknown root, too old", other.server(**OLD)[0], NAME, "TRUST"),
            ("another root with the same name", twin.server()[0], NAME, "TRUST"),
            ("another root with the same name, too old", twin.server(**OLD)[0], NAME, "TRUST"),
            ("signed by itself", itself(self.at / "a")[0], NAME, "TRUST"),
            ("signed by itself, too old", itself(self.at / "b", **OLD)[0], NAME, "TRUST"),
            ("signed by itself, for another name", itself(self.at / "c", name="other.test")[0], NAME, "NAME"),
            ("intermediate is missing", inner[:1], NAME, "TRUST"),
            ("intermediate comes first", inner[::-1], NAME, "DAMAGED"),
            ("signed by another server", below_files[0], NAME, "DAMAGED"),
            ("weak key", itself(self.at / "d", "rsa1024")[0], NAME, "DAMAGED"),
            ("a key that we do not know", ca.server("P-521")[0], NAME, "DAMAGED"),
            ("a key that may not sign", ca.server(extensions="keyUsage=critical,keyAgreement")[0], NAME, "DAMAGED"),
            ("a key for clients only", ca.server(extensions="extendedKeyUsage=clientAuth")[0], NAME, "DAMAGED"),
            ("an extension that must be known and is not", ca.server(extensions="1.2.3.4=critical,DER:0500")[0], NAME, "DAMAGED"),
            ("nothing", [], NAME, "DAMAGED"),
            ("empty", [b""], NAME, "DAMAGED"),
        ):
            with self.subTest(what):
                self.assertEqual(self.fault(chain, name), want)
        for extensions in "extendedKeyUsage=serverAuth,clientAuth", "extendedKeyUsage=anyExtendedKeyUsage", "1.2.3.4=DER:0500", \
                "keyUsage=critical,digitalSignature", "certificatePolicies=critical,1.2.3.4":
            self.assertEqual(self.fault(ca.server(extensions=extensions)[0]), "fine", extensions)

    def test_old_authority(self):
        a = Below(ca, "old", start="20200101000000Z", end="20210101000000Z")
        fault, _, until, _ = self.check(ders(a.server()[0]) + ders(a.pem))
        self.assertEqual((fault, until), ("DATE", 1609459200))

    def test_dates(self):
        for start, end, want, until in (
            ("19600101000000Z", "20400101000000Z", "fine", 2208988800), ("19600101000000Z", "19690101000000Z", "DATE", 0),
            ("20250101000000Z", "21600101000000Z", "fine", 0xffffffff), ("20240229120000Z", "20490101000000Z", "fine", 2493072000),
            ("20250101000000Z", "20500101000000Z", "fine", 2524608000), ("20250101000000Z", "99991231235959Z", "fine", 0xffffffff),
        ):
            fault, _, found, _ = self.check(ders(ca.server(start=start, end=end)[0]))
            self.assertEqual((fault, found), (want, until), (start, end))
        chain = ders(ca.server(start="20300101000000Z", end="20300101000002Z")[0])
        for now, want in ((1893455999, "DATE"), (1893456000, "fine"), (1893456002, "fine"), (1893456003, "DATE")):
            self.do("time %d" % now)
            self.assertEqual(self.check(chain)[0], want, now)

    def test_authorities(self):
        """What a signer must be"""
        for what, extensions, want in (
            ("right", CA + "keyUsage=critical,keyCertSign\n", "fine"),
            ("no word about its use", CA, "fine"),
            ("no authority", "basicConstraints=critical,CA:FALSE\n", "DAMAGED"),
            ("says nothing", "keyUsage=keyCertSign\n", "DAMAGED"),
            ("may not sign certificates", CA + "keyUsage=critical,digitalSignature\n", "DAMAGED"),
            ("none below it, which is so", CA.strip() + ",pathlen:0\n", "fine"),
        ):
            a = Below(ca, "a" + what[:5].replace(" ", ""), extensions)
            self.assertEqual(self.fault(ders(a.server()[0]) + ders(a.pem)), want, what)

    def test_depth(self):
        """Four authorities in a row, and one that allows fewer below it than there are"""
        for path, want in ((None, "fine"), (3, "fine"), (2, "fine"), (1, "DAMAGED"), (0, "DAMAGED")):
            above, chain = ca, []
            for i in range(4):
                above = Below(above, "d%s%d" % (path, i), CA.strip() + (",pathlen:%d\n" % path if i == 1 and path is not None else "\n"))
                chain = ders(above.pem) + chain
            fault, _, _, checks = self.check(ders(above.server()[0]) + chain)
            self.assertEqual(fault, want, path)  # the second from the root has two below it
            self.assertEqual(checks, 5 if want == "fine" else 3)

    def test_limits(self):
        """Names that an authority is limited to"""
        for n, (limits, right) in enumerate((
            ("permitted;DNS:test", True), ("permitted;DNS:board.test", True), ("permitted;DNS:.test", True),
            ("permitted;DNS:.board.test", False), ("permitted;DNS:other.test", False), ("permitted;DNS:est", False),
            ("permitted;DNS.1:other.test,permitted;DNS.2:board.test", True),
            ("excluded;DNS:test", False), ("excluded;DNS:BOARD.test", False), ("excluded;DNS:other.test", True),
            ("excluded;DNS:oard.test", True), ("permitted;DNS:test,excluded;DNS:board.test", False),
            ("permitted;DNS:test,excluded;DNS:a.board.test", True), ("permitted;IP:10.0.0.0/255.0.0.0", True),
            ("permitted;email:other.test,permitted;dirName:dn", True), ("excluded;email:board.test", True),
        )):
            a = Below(ca, "l%d" % n, CA + "nameConstraints=critical,%s\n[dn]\nCN=x\n" % limits)
            self.assertEqual(self.fault(ders(a.server()[0]) + ders(a.pem)), "fine" if right else "NAME", limits)

    # ---- Forged ones

    def test_every_byte(self):
        """Nothing in a chain can change without a fault"""
        for kind, intermediate in (("P-256", "P-256"), ("rsa2048", None)):
            chain = ders(ca.server(kind, intermediate=intermediate)[0])
            found = set()
            for k, der in enumerate(chain):
                for i in range(len(der)):
                    for change in 1, 0x80:
                        forged = bytearray(der)
                        forged[i] ^= change
                        fault = self.check(chain[:k] + [bytes(forged)] + chain[k + 1 :])[0]
                        self.assertNotEqual(fault, "fine", (kind, k, i, change))
                        found.add(fault)
            self.assertLessEqual({"DAMAGED", "NAME", "TRUST"}, found)

    def test_cut_and_longer(self):
        chain = ders(ca.server(intermediate="P-256")[0])
        for k, der in enumerate(chain):
            for n in range(len(der)):
                self.assertNotEqual(self.check(chain[:k] + [der[:n]] + chain[k + 1 :])[0], "fine", (k, n))
            self.assertNotEqual(self.check(chain[:k] + [der + b"\x00"] + chain[k + 1 :])[0], "fine")

    def test_random(self):
        """Changed, cut, longer and mixed with the other one, in pieces: the program is built so that reading past one ends it"""
        dice = random.Random(1)
        chain = ders(ca.server("rsa2048", intermediate="P-384")[0])
        for _ in range(3000):
            forged = [bytearray(der) for der in chain]
            for _ in range(dice.choice((1, 1, 2, 5))):
                der = dice.choice(forged)
                how, at = dice.randrange(4), dice.randrange(len(der))
                if how == 0:
                    der[at] = dice.choice((0, 1, 0x7f, 0x80, 0x82, 0xff, dice.randrange(256)))
                elif how == 1:
                    del der[at : at + dice.randrange(1, 8)]
                elif how == 2:
                    der[at:at] = bytes(dice.randrange(256) for _ in range(dice.randrange(1, 8)))
                else:
                    der[at:] = dice.choice(chain)[at:]
            fault = self.check([bytes(d) for d in forged], piece=dice.choice((1, 5, 100, 100000)))[0]
            self.assertTrue(fault != "fine" or forged == chain, [bytes(d).hex() for d in forged])

    def test_authority_with_the_name_of_ours(self):
        """Made by the server for itself. Ours has not signed what the other one has"""
        fake = Authority(self.at, "root", "P-256")
        inner = Below(fake, "a")
        chain = ders(inner.server()[0]) + ders(inner.pem)
        for more, want in ([], "TRUST"), (ders(fake.pem), "TRUST"), (ders(ca.pem), "DAMAGED"), (ders(fake.pem) + ders(ca.pem), "DAMAGED"):
            self.assertEqual(self.fault(chain + more), want)


if __name__ == "__main__":
    unittest.main()
