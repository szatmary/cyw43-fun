"""Curves and signatures of TLS against the vectors of Wycheproof, on this PC: python tests/wycheproof.py
Needs a C compiler, BEARSSL_PATH, MICRO_ECC_PATH, and in WYCHEPROOF_PATH a copy of https://github.com/C2SP/wycheproof"""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from hs_client import build

CURVES = {"secp256r1": "17", "secp384r1": "18"}  # as in TLS, and in BearSSL


def setUpModule():
    global folder, program
    folder = tempfile.TemporaryDirectory()
    program = build(folder.name, "wycheproof.c")


def tearDownModule():
    folder.cleanup()


class Wycheproof(unittest.TestCase):
    def check(t, name, line, refuses=()):
        """line(group, test) gives the input of the program. refuses: flags of "acceptable" ones that we do not take"""
        path = Path(os.environ["WYCHEPROOF_PATH"]) / "testvectors_v1" / (name + "_test.json")
        tests = [(g, v) for g in json.loads(path.read_text())["testGroups"] for v in g["tests"]]
        r = subprocess.run([program], input="".join(line(g, v) + "\n" for g, v in tests), capture_output=True, text=True)
        t.assertEqual(r.returncode, 0, r.stderr)
        answers = r.stdout.splitlines()
        t.assertEqual(len(answers), len(tests))
        for (g, v), answer in zip(tests, answers):
            good = v["result"] == "valid" or (v["result"] == "acceptable" and not set(v["flags"]) & set(refuses))
            want = v.get("shared", "yes") if good else "no"
            t.assertEqual(answer, want, "%s %d: %s, %s %s" % (name, v["tcId"], v["comment"], v["result"], v["flags"]))

    def test_x25519(t):
        # Points of a low order give a secret of zeros, which TLS 1.3 has to refuse (RFC 8446, 7.4.2)
        t.check("x25519", lambda g, v: "shared 1d %s %s" % (v["private"], v["public"]), ["ZeroSharedSecret"])

    def test_p256(t):
        t.check("ecdh_secp256r1_ecpoint", lambda g, v: "shared 17 %064x %s" % (int(v["private"], 16), v["public"]), ["CompressedPublic", "CompressedPoint"])

    def test_ecdsa(t):
        for curve, sha in ("secp256r1", "sha256"), ("secp384r1", "sha384"):
            t.check("ecdsa_%s_%s" % (curve, sha), lambda g, v: "ecdsa %s %s %s %s" % (
                CURVES[curve], hashlib.new(sha, bytes.fromhex(v["msg"])).hexdigest(), g["publicKey"]["uncompressed"], v["sig"]))

    def rsa(t, what, name, sha):
        # Without the NULL after the name of the hash a signature is not what RFC 8017 says, and we take only that
        t.check(name, lambda g, v: "%s %s %s %s %s" % (what, hashlib.new(sha, bytes.fromhex(v["msg"])).hexdigest(), g["publicKey"]["modulus"],
                                                       g["publicKey"]["publicExponent"], v["sig"]), ["MissingNull"])

    def test_rsa_pss(t):
        for bits, sha, salt in (2048, "sha256", 32), (2048, "sha384", 48), (3072, "sha256", 32), (4096, "sha384", 48), (4096, "sha512", 64):
            t.rsa("pss", "rsa_pss_%d_%s_mgf1_%d" % (bits, sha, salt), sha)

    def test_rsa_pkcs1(t):
        for bits, sha in (2048, "sha256"), (3072, "sha512"), (4096, "sha384"), (4096, "sha512"):
            t.rsa("pkcs1", "rsa_signature_%d_%s" % (bits, sha), sha)

    def test_hmac(t):
        """firmware/crypto/hash.h. A test has a MAC that is cut, and we give three whole ones in a row"""
        for at, sha in enumerate(("sha256", "sha384", "sha512")):
            start = 2 * sum((32, 48, 64)[:at])
            path = Path(os.environ["WYCHEPROOF_PATH"]) / "testvectors_v1" / ("hmac_%s_test.json" % sha)
            tests = [v for g in json.loads(path.read_text())["testGroups"] for v in g["tests"]]
            r = subprocess.run([program], input="".join("hmac %s %s\n" % (v["key"], v["msg"]) for v in tests), capture_output=True, text=True)
            t.assertEqual(r.returncode, 0, r.stderr)
            answers = r.stdout.splitlines()
            t.assertEqual(len(answers), len(tests))
            for v, answer in zip(tests, answers):
                t.assertEqual(answer[start:start + len(v["tag"])] == v["tag"], v["result"] == "valid", "%s %d: %s" % (sha, v["tcId"], v["comment"]))


if __name__ == "__main__":
    unittest.main()
