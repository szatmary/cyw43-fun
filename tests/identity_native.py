"""Tests how the Pico reads certificates and a key for cyw_tls_identity(), pico/tls/tls_identity.c, on this PC:
python tests/identity_native.py. Needs a C compiler, openssl and the Python package cryptography."""

import errno
from pathlib import Path
import subprocess
import tempfile
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from tls_server import Authority, openssl

ROOT = Path(__file__).resolve().parents[1]


def setUpModule():
    global folder, program, files, chain
    folder = tempfile.TemporaryDirectory()
    program = Path(folder.name) / "identity"
    subprocess.run(["cc", "-g", "-O1", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                    f"-I{ROOT}/pico/tls", ROOT / "tests/identity_native.c", ROOT / "pico/tls/tls_identity.c", ROOT / "firmware/crypto/monocypher.c",
                    "-o", program], check=True)
    files = Authority(folder.name, "root", "P-256").server("P-256", intermediate="P-384")
    chain = [c.public_bytes(Encoding.DER) for c in x509.load_pem_x509_certificates(files[0].read_bytes())]


def tearDownModule():
    folder.cleanup()


def run(what, data, *more):
    r = subprocess.run([program, what, *map(str, more)], input=data, capture_output=True)
    assert r.returncode in (0, 1), r.stderr
    return r


def wanted(certificates):
    return b"".join(len(c).to_bytes(2, "big") + c for c in certificates)


class Chain(unittest.TestCase):
    def test_forms(t):
        pem = files[0].read_bytes()
        for data in pem, b"".join(chain), b"some text\n" + pem.replace(b"\n", b"\r\n") + b"more of it", pem.replace(b"\n", b""):
            r = run("chain", data)
            t.assertEqual((r.returncode, r.stdout, r.stderr), (0, wanted(chain), b"2"))
        key = Path(files[1]).read_bytes()
        t.assertEqual(run("chain", key + pem).stdout, wanted(chain))  # other blocks are skipped
        t.assertEqual(run("chain", chain[0]).stdout, wanted(chain[:1]))

    def test_malformed(t):
        pem = files[0].read_bytes()
        for data in (b"", b"no certificate", Path(files[1]).read_bytes(), pem[:200], pem.replace(b"MII", b"M!I", 1), chain[0][:-1],
                     chain[0] + b"\x30", b"\x30\x81\x05" + bytes(5), pem.replace(b"-----END", b"AAAA-----END", 1)):
            t.assertEqual(run("chain", data).returncode, 1, data[:40])
        for cut in range(0, len(pem), 37):  # never outside of what it got
            run("chain", pem[:cut])
            run("chain", b"".join(chain)[:cut])

    def test_no_room(t):
        r = run("chain", files[0].read_bytes(), 500)
        t.assertEqual((r.returncode, r.stderr), (1, b"-1"))


class Key(unittest.TestCase):
    def forms(t, key):
        for form in PrivateFormat.TraditionalOpenSSL, PrivateFormat.PKCS8:
            for encoding in Encoding.PEM, Encoding.DER:
                yield key.private_bytes(encoding, form, NoEncryption())

    def test_ours(t):
        key = serialization.load_pem_private_key(Path(files[1]).read_bytes(), None)
        secret = key.private_numbers().private_value.to_bytes(32, "big")
        for data in t.forms(key):
            r = run("key", data)
            t.assertEqual((r.returncode, r.stdout), (0, secret))
        pem = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        t.assertEqual(run("key", files[0].read_bytes() + b"text\r\n" + pem).stdout, secret)
        # As `openssl ecparam -genkey` writes it: the curve comes first, in a block of its own
        old = openssl("ecparam", "-name", "prime256v1", "-genkey")
        value = serialization.load_pem_private_key(old[old.index(b"-----BEGIN EC PRIVATE"):], None).private_numbers().private_value
        t.assertEqual(run("key", old).stdout, value.to_bytes(32, "big"))

    def test_other_kinds(t):
        for kind in "rsa2048", "P-384", "secp256k1":
            path = Path(folder.name) / (kind + ".key")
            Authority.make_key(path, kind)
            for data in t.forms(serialization.load_pem_private_key(path.read_bytes(), None)):
                r = run("key", data)
                t.assertEqual((r.returncode, r.stdout), (1, b"%d" % errno.ENOTSUP), kind)

    def test_malformed(t):
        key = serialization.load_pem_private_key(Path(files[1]).read_bytes(), None)
        for data in b"", b"text", files[0].read_bytes(), chain[0]:
            r = run("key", data)
            t.assertEqual((r.returncode, r.stdout), (1, b"%d" % errno.EINVAL))
        for data in t.forms(key):
            for cut in range(data.find(b"-----END") if data[:1] == b"-" else len(data) - 1):
                t.assertEqual(run("key", data[:cut]).returncode, 1, cut)
            for at in range(0, len(data), 3):
                run("key", data[:at] + bytes([data[at] ^ 0x21]) + data[at + 1:])  # no read outside, whatever comes of it


if __name__ == "__main__":
    unittest.main()
