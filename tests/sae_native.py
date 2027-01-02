"""SAE of WPA3 on the PC:  python tests/sae_native.py     needs a C compiler and MICRO_ECC_PATH
firmware/wifi/sae.c and sae_curve.c against the examples of IEEE 802.11 (annex J.10) and RFC 9380 (J.1.2), against
tests/virtual/sae.py, and with a side that breaks the rules."""
import ctypes
import os
import pathlib
import random
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests/virtual"))
import sae

GOOD, OURS_AGAIN, BAD = 0, 1, 2
# RFC 9380, J.1.2: u[0], and Q as x and y
MAPS = (
    ("b22d487045f80e9edcb0ecc8d4bf77833e2bf1f3a54004d7df1d57f4802d311f",
     "f871caad25ea3b59c16cf87c1894902f7e7b2c822c3d3f73596c5ace8ddd14d1"
     "87b9ae23335bee057b99bac1e68588b18b5691af476234b8971bc4f011ddc99b"),
    ("c7f96eadac763e176629b09ed0c11992225b3a5ae99479760601cbd69c221e58",
     "fc3f5d734e8dce41ddac49f47dd2b8a57257522a865c124ed02b92b5237befa4"
     "fe4d197ecf5a62645b9690599e1d80e82c500b22ac705a0b421fac7b47157866"),
    ("314e8585fa92068b3ea2c3bab452d4257b38be1c097d58a21890456c2929614d",
     "f164c6674a02207e414c257ce759d35eddc7f55be6d7f415e2cc177e5d8faa84"
     "3aa274881d30db70485368c0467e97da0e73c18c1d00f34775d012b6fcee7f97"),
    ("752d8eaa38cd785a799a31d63d99c2ae4261823b4a367b133b2c6627f48858ab",
     "324532006312be4f162614076460315f7a54a6f85544da773dc659aca0311853"
     "8d8197374bcd52de2acfefc8a54fe2c8d8bebd2a39f16be9b710e4b1af6ef883"),
    ("0e1527840b9df2dfbef966678ff167140f2b27c4dccd884c25014dce0e41dfa3",
     "5c4bad52f81f39c8e8de1260e9a06d72b8b00a0829a8ea004a610b0691bea5d9"
     "c801e7c0782af1f74f24fc385a8555da0582032a3ce038de637ccdcb16f7ef7b"),
)
# IEEE 802.11-2020, J.10. The element is the one by hash, the rest is an exchange by hunting-and-pecking
NUMBER = bytes.fromhex(
    "992465fd3daa3c60aa6565b7f62a2a7f2e12dd12f198faf4fbed89d7ff1ace94")
HIDE = bytes.fromhex(
    "9507a90f777a044d6a0830b91ea3d5dd70bece44e1acffb86983b5e1bf9fb322")
OUR_COMMIT = bytes.fromhex(
    "13002e2c0f0db52440ad146d967114ce005ce1eab0aa2c2e5c2871b774f6c2575c65d5ad9e00829707aa36ba8b859738fc961d08243505f4"
    "7c035376d7ac4bc8d7b95083bf43827d0fc31ed778dd3671fd21a46d1091d64b6f9a1e1272621325dbe1")
THEIR_COMMIT = bytes.fromhex(
    "1300591b96f3397fb945100848e7b550543b6720d88337ee93fc49fd6df7e08b5223e71b9bb048d3873f20556953a96c91536fd8ee6ca9b4"
    "a68a148b056a909be03e83ae208f60f8ef5537858074db06687032399862999b511e0a1552a5fea317c2")
KCK = bytes.fromhex(
    "1e733f6d9bd53256287304338831b09a39406d121017073a5c30db36f36cb81a")
PMK = bytes.fromhex(
    "4e4dfab1a2dd8ac1a91790f953faaa452ae5c6873ab75b63605ba663f8a7fe59")
PMKID = bytes.fromhex(
    "8747a600eea3f9f22475df58ca1e5498")
ELEMENT_X = bytes.fromhex(
    "c93049b9e64000f848201649e999f2b5c22dea69b5632c9df4d633b8aa1f6c1e")
ELEMENT_Y = bytes.fromhex(
    "73634e94b53d82e7383a8d258199d9dc1a5ee8269d060382ccbf33e614ff59a0")


def build(folder):
    to = pathlib.Path(folder, "sae.so")
    at = [ROOT / "firmware" / f for f in ("wifi/sae.c", "wifi/kdf.c", "crypto/ecc.c", "crypto/sha256.c", "crypto/monocypher.c")]
    subprocess.run(["cc", "-shared", "-fPIC", "-O2", "-g", "-Wall", "-Wno-unused", "-Werror", "-fsanitize=undefined", "-fno-sanitize-recover=all",
                    "-fno-sanitize=alignment", "-I", os.environ["MICRO_ECC_PATH"], "-I", ROOT / "firmware/crypto", ROOT / "tests/sae_native.c",
                    ROOT / "tests/sha256_blocks.c", *at, "-o", to], check=True)
    return ctypes.CDLL(str(to))


def setUpModule():
    global folder, c, keep, chance, planned
    folder = tempfile.TemporaryDirectory()
    c, chance, planned = build(folder.name), random.Random(1), []
    for f in "sae_begin", "sae_hunt", "sae_hash_for", "sae_take_confirm":
        getattr(c, f).restype = ctypes.c_bool
    c.sae_token.restype = ctypes.c_void_p

    @ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_uint)
    def draw(to, size):
        ctypes.memmove(to, planned.pop(0) if planned else chance.randbytes(size), size)
        return 1
    keep = draw
    ctypes.c_void_p.in_dll(c, "random_of_test").value = ctypes.cast(draw, ctypes.c_void_p).value


def tearDownModule():
    folder.cleanup()


class Chip:  # sae_t of sae.h
    def __init__(s, password, by_hash, ours, theirs, name=b"net"):
        s.state, s.by_hash = ctypes.create_string_buffer(1024), by_hash
        s.good = c.sae_begin(s.state, by_hash, hashed(name, password) if by_hash else password, ours, theirs)

    def commit(s, token=b""):
        out = ctypes.create_string_buffer(600)
        size = c.sae_commit(s.state, token, len(token), out)
        return out.raw[:size]

    def take_commit(s, data):
        return c.sae_take_commit(s.state, data, len(data))

    def confirm(s):
        out = ctypes.create_string_buffer(34)
        c.sae_confirm(s.state, out)
        return out.raw

    def proved(s, data):
        return c.sae_take_confirm(s.state, data, len(data))

    def keys(s):  # behind element, number and the two commits
        at = 64 + 32 + 2 * 96
        return s.state.raw[at:at + 32], s.state.raw[at + 32:at + 64], s.state.raw[at + 64:at + 80]


def hashed(name, password):
    out = ctypes.create_string_buffer(64)
    c.sae_hash(name, password, out)
    return out.raw


def hunt(password, a, b):
    out = ctypes.create_string_buffer(64)
    return out.raw if c.sae_hunt(password, a, b, out) else None


def count(call, *a):
    counter = ctypes.c_uint32.in_dll(c, "multiplications")
    before = counter.value
    call(*a)
    return counter.value - before


def pair():
    return chance.randbytes(6), chance.randbytes(6)


def words():
    return bytes(chance.randrange(32, 127) for _ in range(chance.randrange(8, 64)))


class Vectors(unittest.TestCase):
    def test_map(t):
        for u, q in MAPS:
            out = ctypes.create_string_buffer(64)
            c.test_map(bytes.fromhex(u), out)
            t.assertEqual(out.raw.hex(), q)
            t.assertEqual(sae.raw(*sae.swu(int(u, 16))).hex(), q)

    def test_by_hash(t):
        a, b, out = bytes.fromhex("00095b66ec1e"), bytes.fromhex("000b6bd90246"), ctypes.create_string_buffer(64)
        # The example has a password identifier. It stands behind the password there
        t.assertTrue(c.sae_hash_for(hashed(b"byteme", b"mekmitasdigoatpsk4internet"), a, b, out))
        t.assertEqual(out.raw, ELEMENT_X + ELEMENT_Y)
        t.assertEqual(sae.raw(*sae.by_hash(b"byteme", b"mekmitasdigoatpsk4internet", a, b)), out.raw)

    def test_exchange(t):
        a, b = bytes.fromhex("4d3f2fffe387"), bytes.fromhex("a5d8aa958e3c")
        planned.extend(sae_draws(NUMBER, HIDE))
        s = Chip(b"mekmitasdigoat", False, a, b)
        t.assertFalse(planned)
        t.assertEqual(s.commit(), OUR_COMMIT)
        t.assertEqual(s.take_commit(THEIR_COMMIT), GOOD)
        t.assertEqual(s.keys(), (KCK, PMK, PMKID))


def sae_draws(number, hide):  # hunting-and-pecking draws one in each of its 40 rounds before them
    return [chance.randbytes(32) for _ in range(40)] + [number, hide]


class Both(unittest.TestCase):  # with the other implementation
    def both(t, by_hash, password=None, other=None):
        ours, theirs = pair()
        password = password or words()
        other = other or password
        s = Chip(password, by_hash, ours, theirs)
        t.assertTrue(s.good)
        return s, sae.Sae(other, sae.by_hash(b"net", other, ours, theirs) if by_hash else sae.by_hunt(other, ours, theirs), by_hash)

    def test_elements(t):
        for _ in range(60):
            (a, b), password, name = pair(), words(), chance.randbytes(chance.randrange(1, 33)).replace(b"\0", b"x")
            t.assertEqual(hunt(password, a, b), sae.raw(*sae.by_hunt(password, a, b)))
            t.assertEqual(hunt(password, b, a), hunt(password, a, b))
            out = ctypes.create_string_buffer(64)
            t.assertTrue(c.sae_hash_for(hashed(name, password), a, b, out))
            t.assertEqual(out.raw, sae.raw(*sae.by_hash(name, password, a, b)))

    def test_handshake(t):
        for by_hash in (False, True) * 4:
            s, o = t.both(by_hash)
            o.take_commit(s.commit())
            t.assertEqual(s.take_commit(o.commit()), GOOD)
            t.assertEqual(s.keys(), (o.kck, o.pmk, o.pmkid))
            t.assertTrue(o.proved(s.confirm()) and o.proved(s.confirm()))
            t.assertTrue(s.proved(o.confirm()) and s.proved(o.confirm()))

    def test_wrong_password(t):
        for by_hash in False, True:
            s, o = t.both(by_hash, b"password one", b"password two")
            o.take_commit(s.commit())
            t.assertEqual(s.take_commit(o.commit()), GOOD)  # nobody can see it yet
            t.assertFalse(s.proved(o.confirm()) or o.proved(s.confirm()))

    def test_token(t):
        for by_hash in False, True:
            s, o = t.both(by_hash)
            for size in 1, 32, 254:
                token, n = chance.randbytes(size), ctypes.c_uint32()
                request = sae.GROUP + (sae.element(sae.TOKEN, token) if by_hash else token)
                at = c.sae_token(by_hash, request, len(request), ctypes.byref(n))
                t.assertEqual(ctypes.string_at(at, n.value), token)
                t.assertEqual(s.commit(token), sae.GROUP + (s.commit()[2:] + sae.element(sae.TOKEN, token) if by_hash else token + s.commit()[2:]))
            for bad in b"", sae.GROUP, b"\x14\0" + bytes(32), sae.GROUP + sae.element(sae.TOKEN, b""), sae.GROUP + sae.element(92, b"xy"):
                if by_hash or len(bad) < 4 or bad[0] != 19:
                    t.assertFalse(c.sae_token(by_hash, bad, len(bad), ctypes.byref(n)))

    def test_rejected_groups(t):
        s, o = t.both(True)
        o.take_commit(s.commit(), b"\x14\0\x15\0")
        t.assertEqual(s.take_commit(o.commit(rejected=b"\x14\0\x15\0")), GOOD)
        t.assertTrue(s.proved(o.confirm()))
        s, o = t.both(True)
        t.assertEqual(s.take_commit(o.commit(rejected=b"\x14\0\x13\0")), BAD)  # somebody wants us to take another group


class Attacks(unittest.TestCase):
    def test_reflection(t):
        for by_hash in False, True:
            s = Chip(b"password", by_hash, *pair())
            t.assertEqual(s.take_commit(s.commit()), OURS_AGAIN)
            t.assertEqual(s.keys(), (bytes(32), bytes(32), bytes(16)))

    def test_our_confirm(t):
        s, o = Both().both(True)
        o.take_commit(s.commit())
        s.take_commit(o.commit())
        t.assertFalse(s.proved(s.confirm()))

    def test_commits(t):
        ours, theirs = pair()
        s, n, p = Chip(b"password", True, ours, theirs), sae.N, sae.P
        good = sae.raw(5, *sae.multiply(77, sae.by_hash(b"net", b"password", ours, theirs)))
        x, y = good[32:64], good[64:]
        point = sae.by_hash(b"net", b"password", ours, theirs)
        negative = sae.multiply(5, point)
        for what, data in {
                "scalar 0": sae.raw(0) + x + y, "scalar 1": sae.raw(1) + x + y, "scalar n": sae.raw(n) + x + y, "scalar all ones": b"\xff" * 32 + x + y,
                "no point": sae.raw(5) + x + x, "infinity": sae.raw(5, 0, 0), "x above p": sae.raw(5, p + 5) + y, "y above p": sae.raw(5) + x + b"\xff" * 32,
                "the sum is infinity": sae.raw(5, negative[0], p - negative[1]), "too short": good[:-1], "nothing": b""}.items():
            t.assertEqual(s.take_commit(sae.GROUP + data), BAD, what)
        t.assertEqual(s.take_commit(b"\x14\0" + good), BAD)
        t.assertEqual(s.take_commit(b"\x13\1" + good), BAD)
        t.assertEqual(s.take_commit(sae.GROUP + good), GOOD)

    def test_same_work(t):  # whatever the password: only the number of calculations, not how long each takes
        works = {(count(hashed, b"net", w), count(hunt, w, *pair())) for w in (words() for _ in range(200))}
        t.assertEqual(len(works), 1, works)
        print("multiplications by hash and by hunting: %d, %d" % works.pop())


if __name__ == "__main__":
    unittest.main()
