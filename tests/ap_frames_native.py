"""Joining our own access point, on this PC, without a board: python tests/ap_frames_native.py     needs a C compiler
firmware/wifi/ap.c with its keys, against a station written from IEEE 802.11 (with sae.py and cipher.py of tests/virtual) and not from
firmware/wifi. Also what such a station should not do, and what somebody else can send in its name. Time passes only when a test says so."""

from ctypes import CFUNCTYPE, c_bool, c_uint32, c_uint8, c_void_p, string_at
from pathlib import Path
import ctypes
import hashlib
import hmac
import os
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests/virtual"))
import sae
from access_point import (ACK, ACTION, ALL, ASSOCIATE, ASSOCIATED, AUTHENTICATE, CONTENT, DATA, DEAUTHENTICATE, EAPOL, ENCRYPTED, LENGTH, MIC, NONCE,
                          PAIR, RSN, RSNX, SECURE, SNAP, SUITE, TIMEOUT, TO_NET, element, elements, key_message, network_key, pair_keys, sign)
from cipher import HEAD, HIDDEN, bip_seal, ccmp_number, ccmp_open, ccmp_seal
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap

WPA2, BOTH, WPA3 = 1, 2, 3  # ap_security_t
NAME, PASSWORD = b"the network", b"a good password"
AP = bytes.fromhex("021a11000001")
CAN, MUST = 0x80, 0xc0


def setUpModule():
    global folder, library
    folder = tempfile.TemporaryDirectory()
    Path(folder.name, "cyw_chip.h").write_text("#include <stdio.h>\n#include <stdint.h>\nuint32_t cyw_time_us(void);\n")
    library = Path(folder.name) / "point.so"
    wifi, crypto = ROOT / "firmware/wifi", ROOT / "firmware/crypto"
    subprocess.run(["cc", "-std=gnu11", "-g", "-O1", "-shared", "-fPIC", "-Wall", "-Wextra", "-Wno-unused-parameter", "-Wno-sign-compare", "-Werror",
                    "-fsanitize=undefined", "-fno-sanitize-recover=all",
                    "-DCYW_NET_BARE=1", "-DCYW_NET_AP=1", "-DWPA_OF_TEST", "-DMAC_AES_OF_TEST", "-I", folder.name, "-I", os.environ["MICRO_ECC_PATH"],
                    *(x for d in (crypto, ROOT / "firmware/radio", wifi) for x in ("-I", d)), ROOT / "tests/virtual/point.c", ROOT / "tests/virtual/off_chip.c",
                    *(wifi / f"{f}.c" for f in ("ap", "wpa_ap", "sae_ap", "parts", "wpa_parts", "ccmp", "tkip", "cmac", "kdf", "kept", "protect", "query",
                                                "sae", "sae_curve", "sae_work")),
                    *(crypto / f"{f}.c" for f in ("ecc", "sha256", "monocypher")), ROOT / "tests/sha256_blocks.c", "-o", library], check=True)


def tearDownModule():
    folder.cleanup()


class Python(ctypes.Structure):
    _fields_ = [("us", CFUNCTYPE(c_uint32)), ("send", CFUNCTYPE(None, c_void_p, c_uint32)), ("beacon", CFUNCTYPE(None, c_void_p, c_uint32)),
                ("key", CFUNCTYPE(None, c_uint32, c_void_p, c_uint32)), ("packet", CFUNCTYPE(None, c_void_p, c_void_p, c_uint32)),
                ("hmac", CFUNCTYPE(None, c_void_p, c_uint32, c_void_p, c_uint32, c_void_p)), ("aes", CFUNCTYPE(None, c_void_p, c_void_p, c_bool))]


class Point:
    """The access point. One at a time: the library has its state"""

    def __init__(p, security):
        p.time, p.sent, p.packets, p.keys = 1000, [], [], {}
        p.c = ctypes.CDLL(str(library))
        kinds = dict(Python._fields_)
        p.python = Python(kinds["us"](lambda: p.time & 0xffffffff), kinds["send"](lambda at, n: p.sent.append(string_at(at, n))),
                          kinds["beacon"](lambda at, n: n and setattr(p, "beacon", string_at(at, n))),
                          kinds["key"](lambda which, at, number: p.keys.__setitem__(which, string_at(at, 16))),
                          kinds["packet"](lambda sender, at, n: p.packets.append((string_at(sender, 6), string_at(at, n)))),
                          kinds["hmac"](p.hmac), kinds["aes"](p.aes))
        p.c.point_start(ctypes.byref(p.python), hashlib.sha256(b"seed").digest())
        assert p.c.point_open(AP, NAME, PASSWORD if security > WPA2 else b"", network_key(NAME, PASSWORD), security)

    def hmac(p, key, n, at, size, out):
        ctypes.memmove(out, hmac.new(string_at(key, n), string_at(at, size), hashlib.sha1).digest(), 20)

    def aes(p, key, block, back):
        c = Cipher(algorithms.AES(string_at(key, 16)), modes.ECB())
        ctypes.memmove(block, (c.decryptor() if back else c.encryptor()).update(string_at(block, 16)), 16)

    def run(p, ms=20):
        """-> what it has sent meanwhile. The MAC hides data of stations with a key on its way, which is not so here"""
        for _ in range(ms):
            p.time += 1000
            p.c.point_step()
        sent, p.sent = p.sent, []
        return sent

    def hears(p, frame, ms=20):
        p.c.point_frame(frame, len(frame))
        return p.run(ms)

    def stations(p):
        to = (c_uint8 * 24)()
        return [bytes(to[6 * i:6 * i + 6]) for i in range(p.c.point_stations(to))]

    def close(p):
        p.sent = []
        p.c.point_close()
        sent = p.run(1)
        p.run(300)
        return sent


class Station:
    def __init__(s, point, last=1, password=PASSWORD, by_hash=True, protects=CAN, knows_hash=True, way=8):
        s.p, s.address, s.password = point, bytes([2, 0x22, 0x33, 0x44, 0x55, last]), password
        s.by_hash, s.way, s.number, s.heard, s.sequence = by_hash, way, 0, 0, 0
        s.rsn = b"\1\0" + SUITE + b"\4\1\0" + SUITE + b"\4\1\0" + SUITE + bytes([way, protects, 0])
        s.cipher = b"\0\0" + SUITE + b"\6" if protects & CAN else b""
        s.more = element(RSNX, b"\x20") if knows_hash and way == 8 else b""
        s.pmk, s.pmkid, s.keys = network_key(NAME, password), None, None

    def head(s, kind, flags=0, to=AP):
        s.sequence += 1
        return bytes([kind, flags, 0, 0]) + AP + s.address + to + struct.pack("<H", (s.sequence & 4095) << 4)

    def manage(s, kind, body, hidden=False, ms=20):
        """-> the bodies of the answers of the same or the answering kind for us"""
        if hidden:
            s.number += 1
            return s.p.hears(ccmp_seal(s.keys[2], s.head(kind), s.number, body), ms)
        return s.p.hears(s.head(kind) + body, ms)

    def authentications(s, sent):
        return [struct.unpack_from("<HHH", f, HEAD) + (f[HEAD + 6:],) for f in sent if f[0] == AUTHENTICATE and f[4:10] == s.address]

    def say(s, step, status, data, ms=20):
        return s.authentications(s.manage(AUTHENTICATE, struct.pack("<HHH", 3, step, status) + data, ms=ms))

    def begin(s):
        ours = s.address, AP
        s.sae = sae.Sae(s.password, sae.by_hash(NAME, s.password, *ours) if s.by_hash else sae.by_hunt(s.password, *ours), s.by_hash)

    def commit(s, token=b"", **more):
        return s.say(1, sae.BY_HASH if s.by_hash else 0, s.sae.commit(token, **more))

    def meet(s):
        """All of SAE -> the status of its end"""
        s.begin()
        (_, step, status, data), = s.commit()
        assert (step, status, len(data)) == (1, sae.BY_HASH if s.by_hash else 0, 98)
        s.sae.take_commit(data)
        answers = s.say(2, 0, s.sae.confirm())
        (_, step, status, data), = answers
        assert step == 2
        if not status:
            assert s.sae.proved(data)
            s.pmk, s.pmkid = s.sae.pmk, s.sae.pmkid
        return status

    def ask(s, name=b"", ms=20):
        """Asks to join -> status, and what it has sent"""
        rsn = s.rsn + (b"\1\0" + name + s.cipher[2:] if name else s.cipher)
        s.offer = element(RSN, rsn) + s.more
        sent = s.manage(ASSOCIATE, struct.pack("<HH", 0x411, 10) + element(0, NAME) + s.offer, ms=ms)
        s.answer = next(f for f in sent if f[0] == ASSOCIATED)
        return struct.unpack_from("<H", s.answer, HEAD + 2)[0], sent

    def messages(s, sent):
        return [f[HEAD + 8:] for f in sent if f[0] == DATA and f[4:10] == s.address and f[HEAD:HEAD + 8] == SNAP + EAPOL]

    def tell(s, message):
        return s.p.hears(s.head(DATA, TO_NET) + SNAP + EAPOL + message)

    def take_keys(s, sent, offer=None):
        """The four messages"""
        m, = s.messages(sent)
        info, counter = struct.unpack_from(">HxxQ", m, 5)
        wpa3 = s.way == 8
        assert info == ACK | PAIR | (0 if wpa3 else 2), hex(info)
        if wpa3:
            assert m[CONTENT:] == element(0xdd, SUITE + b"\4" + s.pmkid)
        nonce = os.urandom(32)
        keys = pair_keys(s.pmk, AP, s.address, m[NONCE:NONCE + 32], nonce, wpa3)
        answers = s.messages(s.tell(key_message(MIC | PAIR, counter, nonce, data=s.offer if offer is None else offer, kck=keys[0], wpa3=wpa3)))
        if not answers:
            return False
        m, = answers
        info, counter = struct.unpack_from(">HxxQ", m, 5)
        assert info & (SECURE | ENCRYPTED | MIC) == SECURE | ENCRYPTED | MIC and sign(m, keys[0]) == m
        s.content = aes_key_unwrap(keys[1], m[CONTENT:])
        s.tell(key_message(MIC | PAIR | SECURE, counter, kck=keys[0], wpa3=wpa3))
        s.keys = keys
        return True

    def join(s):
        if s.way == 8:
            assert s.meet() == 0
        status, sent = s.ask()
        assert not status, status
        assert s.take_keys(sent)
        return s

    def protected(s, sent):
        """Management frames for us that only the access point can have made: (kind, body)"""
        out = []
        for f in sent:
            if f[4:10] == s.address and f[1] & HIDDEN and not f[0] & 0x0c:
                number, _ = ccmp_number(f)
                assert number > s.heard
                s.heard = number
                out.append((f[0], ccmp_open(s.keys[2], f)))
        return out


def key_of(content, kind):
    """A key for everybody in message 3: what is behind its name"""
    at = 0
    while at < len(content) and content[at + 1:at + 2]:
        n = content[at + 1]
        if content[at] == 0xdd and content[at + 2:at + 6] == SUITE + bytes([kind]):
            return content[at + 6:at + 2 + n]
        at += 2 + n


class Frames(unittest.TestCase):
    def point(s, security):
        p = Point(security)
        s.addCleanup(p.close)
        return p

    def test_joins(s):
        for by_hash in True, False:
            for security in WPA3, BOTH:
                with s.subTest(by_hash=by_hash, security=security):
                    p = Point(security)
                    a = Station(p, by_hash=by_hash, knows_hash=by_hash).join()
                    s.assertEqual(p.stations(), [a.address])
                    s.assertEqual(p.keys[0], a.keys[2])
                    s.assertEqual(key_of(a.content, 1)[2:], p.keys[4])
                    offered = elements(p.beacon[HEAD + 12:])
                    s.assertIn(element(RSN, offered[RSN]) + element(RSNX, offered[RSNX]), a.content)  # it can see that the beacon was genuine
                    packet = b"\x08\0" + b"hello"
                    a.number += 1
                    p.hears(ccmp_seal(a.keys[2], a.head(DATA, TO_NET), a.number, SNAP + packet))
                    s.assertEqual(p.packets, [(a.address, packet)])
                    p.close()

    def test_wpa2_next_to_it(s):
        """Old stations join a network with both, also those that protect management frames, and not one with only WPA3"""
        p = s.point(BOTH)
        old = Station(p, 1, way=2, protects=0).join()
        better = Station(p, 2, way=2).join()
        s.assertIsNone(key_of(old.content, 9))
        s.assertIsNotNone(key_of(better.content, 9))
        new = Station(p, 3).join()
        s.assertEqual(p.stations(), [x.address for x in (old, better, new)])
        old.manage(DEAUTHENTICATE, b"\3\0"), better.manage(DEAUTHENTICATE, b"\3\0")
        s.assertEqual(p.stations(), [x.address for x in (better, new)])
        p.close()
        p = s.point(WPA3)
        s.assertEqual(Station(p, 4, way=2).ask()[0], 43)

    def test_only_wpa2(s):
        p = s.point(WPA2)
        Station(p, way=2, protects=0).join()
        s.assertNotIn(RSNX, elements(p.beacon[HEAD + 12:]))
        a = Station(p, 2)
        a.begin()
        s.assertEqual([x[2] for x in a.commit()], [13])

    def test_wrong_password(s):
        p = s.point(WPA3)
        bad = Station(p, password=b"a bad password")
        s.assertEqual(bad.meet(), 15)
        s.assertEqual(bad.ask()[0], 53)
        Station(p).join()

    def test_without_sae(s):
        """Who only says that it did it has no key, and one with a key of its own invention does not get further than the messages"""
        p = s.point(BOTH)
        s.assertEqual(Station(p, 1).ask()[0], 53)
        s.assertEqual(Station(p, 1).ask(bytes(16))[0], 53)
        Station(p, 2).join()
        thief = Station(p, 3)
        thief.pmk = bytes(32)
        s.assertEqual(thief.ask(bytes(16))[0], 53)

    def test_protection_is_a_must(s):
        p = s.point(BOTH)
        a = Station(p, protects=0)
        s.assertEqual(a.meet(), 0)
        s.assertEqual(a.ask()[0], 31)

    def test_step_down(s):
        """Somebody has taken hash-to-element, or WPA3, out of our beacons, and the station says what it has seen or knows"""
        p = s.point(BOTH)
        a = Station(p, by_hash=False, knows_hash=True)
        s.assertEqual(a.meet(), 0)
        s.assertEqual(a.ask()[0], 1)
        b = Station(p, 2)
        s.assertEqual(b.meet(), 0)
        _, sent = b.ask()
        s.assertFalse(b.take_keys(sent, element(RSN, b.rsn + b.cipher)))  # other parts than in its request
        s.assertEqual(p.stations(), [])

    def test_kept_key(s):
        p = s.point(WPA3)
        a = Station(p).join()
        a.manage(DEAUTHENTICATE, b"\3\0", hidden=True)
        s.assertEqual(p.stations(), [])
        s.assertEqual(a.ask(bytes(16))[0], 53)
        status, sent = a.ask(a.pmkid)
        s.assertEqual(status, 0)
        s.assertTrue(a.take_keys(sent))
        p.close()
        p = s.point(WPA3)  # it knows nothing of the time before
        a.p = p
        s.assertEqual(a.ask(a.pmkid)[0], 53)

    def test_lost_and_repeated(s):
        p = s.point(WPA3)
        a = Station(p)
        a.begin()
        first, = a.commit()
        again, = a.commit()  # our answer got lost
        s.assertEqual(first, again)
        a.sae.take_commit(first[3])
        confirm = a.sae.confirm()
        (_, _, status, one), = a.say(2, 0, confirm)
        (_, _, status, two), = a.say(2, 0, a.sae.confirm())
        s.assertTrue(a.sae.proved(one) and a.sae.proved(two))
        a.pmk, a.pmkid = a.sae.pmk, a.sae.pmkid
        s.assertTrue(a.take_keys(a.ask()[1]))
        # Who has heard all that and sends it again has nothing of it, and the station stays
        p.run(3000)
        again, = a.commit()
        s.assertNotEqual(first, again)
        s.assertEqual(a.say(2, 0, confirm)[0][2], 15)
        s.assertEqual(p.stations(), [a.address])

    def test_bad_commits(s):
        p = s.point(WPA3)
        a = Station(p)
        a.begin()
        good = a.sae.commit()
        s.assertEqual([(x[2], x[3]) for x in a.say(1, sae.BY_HASH, b"\x14\0" + good[2:])], [(77, b"\x14\0")])
        for name, data in {"short": good[:-1], "nothing": b"", "not on the curve": good[:-1] + bytes([good[-1] ^ 1]), "scalar 0": good[:2] + bytes(32) + good[34:],
                           "scalar 1": good[:2] + bytes(31) + b"\1" + good[34:], "refused 19": good + sae.element(sae.REJECTED, b"\x13\0"),
                           "much behind it": good + bytes(300)}.items():
            with s.subTest(name):
                s.assertEqual(a.say(1, sae.BY_HASH, data), [])
        s.assertEqual(a.say(1, 5, good), [])
        s.assertEqual(a.say(2, 0, bytes(34)), [])
        a.by_hash and s.assertEqual(a.meet(), 0)
        # Of the groups that it had tried before something goes into the key
        b = Station(p, 2)
        b.begin()
        (_, _, _, data), = b.commit(rejected=b"\x14\0\x15\0")
        b.sae.take_commit(data, b"\x14\0\x15\0".ljust(32, b"\0"))
        (_, _, status, data), = b.say(2, 0, b.sae.confirm())
        s.assertTrue(not status and b.sae.proved(data))

    def test_two_at_once(s):
        """The second needs a token, waits, and comes next"""
        for by_hash in True, False:
            with s.subTest(by_hash=by_hash):
                p = Point(WPA3)
                a, b, c = (Station(p, i, by_hash=by_hash, knows_hash=by_hash) for i in (1, 2, 3))
                for x in a, b, c:
                    x.begin()
                (_, _, _, data), = a.commit()
                (_, _, status, answer), = b.commit()
                s.assertEqual((status, answer[:2]), (sae.WANTS_TOKEN, sae.GROUP))
                token = answer[5:] if by_hash else answer[2:]
                s.assertEqual(len(token), 32)
                s.assertEqual([x[2] for x in c.commit(token)], [sae.WANTS_TOKEN])  # it is that of b
                s.assertEqual(b.commit(token), [])
                a.sae.take_commit(data)
                sent = a.manage(AUTHENTICATE, struct.pack("<HHH", 3, 2, 0) + a.sae.confirm())
                s.assertTrue(a.sae.proved(a.authentications(sent)[0][3]))
                (_, _, status, data), = b.authentications(sent)
                b.sae.take_commit(data)
                (_, _, status, data), = b.say(2, 0, b.sae.confirm())
                s.assertTrue(b.sae.proved(data))
                p.close()

    def test_who_never_answers(s):
        p = s.point(WPA3)
        a, b = Station(p, 1), Station(p, 2)
        a.begin()
        s.assertEqual(len(a.commit()), 1)
        p.run(2100)
        s.assertEqual(b.meet(), 0)

    def test_forged_goodbye(s):
        p = s.point(BOTH)
        a = Station(p).join()
        a.manage(DEAUTHENTICATE, b"\3\0")
        s.assertEqual(p.stations(), [a.address])
        a.manage(DEAUTHENTICATE, b"\3\0", hidden=True)
        s.assertEqual(p.stations(), [])

    def test_somebody_with_its_address(s):
        """Asks to join. The access point asks the station, which is still there"""
        p = s.point(BOTH)
        a = Station(p).join()
        status, sent = a.ask(a.pmkid)
        s.assertEqual(status, 30)
        s.assertEqual(elements(a.answer[HEAD + 6:])[TIMEOUT], b"\3" + struct.pack("<I", 1000))
        (kind, question), = a.protected(sent)
        s.assertEqual((kind, question[:2]), (ACTION, b"\x08\0"))
        a.manage(ACTION, b"\x08\1" + question[2:], hidden=True)
        s.assertEqual(a.protected(p.run(1500)), [])
        s.assertEqual(p.stations(), [a.address])
        # It has really lost its keys
        s.assertEqual(a.ask(a.pmkid)[0], 30)
        p.run(1100)
        status, sent = a.ask(a.pmkid)
        s.assertEqual(status, 0)
        a.number = a.heard = 0
        s.assertTrue(a.take_keys(sent))
        s.assertEqual(p.stations(), [a.address])

    def test_questions(s):
        p = s.point(WPA3)
        a = Station(p).join()
        s.assertEqual(a.protected(a.manage(ACTION, b"\x08\0ab", hidden=True)), [(ACTION, b"\x08\1ab")])
        s.assertEqual(a.protected(a.manage(ACTION, b"\x08\0ab")), [])

    def test_goodbye_to_all(s):
        """It has a proof made with the key of message 3, and its number is higher than the one there"""
        p = s.point(WPA3)
        a = Station(p).join()
        key = key_of(a.content, 9)
        s.assertEqual(key[:2], b"\4\0")
        sent = p.close()
        s.assertEqual(len(sent), 2)
        for i, f in enumerate(sent):
            s.assertEqual(f[4:10], ALL)
            number = int.from_bytes(f[-14:-8], "little")
            s.assertEqual(number, int.from_bytes(key[2:8], "little") + 1 + i)
            s.assertEqual(f, bip_seal(key[8:], f[:HEAD], number, f[HEAD:HEAD + 2], 4))

    def test_silent_one(s):
        """It is thrown out with a goodbye that it believes"""
        p = s.point(WPA3)
        a = Station(p).join()
        out = a.protected(p.run(72000))
        s.assertEqual(out, [(DEAUTHENTICATE, b"\4\0")])
        s.assertEqual(p.stations(), [])


if __name__ == "__main__":
    unittest.main()
