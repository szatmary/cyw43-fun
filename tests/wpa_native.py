"""Keys of WPA2 on the PC:  python tests/wpa_native.py     needs clang or gcc and the package cryptography
firmware/wifi/wpa.c as firmware/wifi has it in the chip. The messages of the access point are made by
tests/virtual/access_point.py."""
import ctypes
import hashlib
import hmac
import os
import pathlib
import random
import subprocess
import sys
import tempfile
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests/virtual"))
from access_point import (ACK, AES, ENCRYPTED, INSTALL, MIC, PAIR as PAIRWISE, SECURE, TKIP, group_element, key_message,
                          pair_keys, sign, wrapped)

PAIR, GROUP = 0, 1
AP, ME = bytes.fromhex("02aabbccdd01"), bytes.fromhex("021122334455")
bad = 0


def ok(what, good):
    global bad
    bad += not good
    print("%-4s %s" % ("ok" if good else "FAIL", what))


def rsn(group, abilities=b"\0\0"):
    suite = b"\0\x0f\xac"
    body = b"\1\0" + suite + bytes([group]) + b"\1\0" + suite + b"\4" + b"\1\0" + suite + b"\2" + abilities
    return bytes([48, len(body)]) + body


class AccessPoint:
    def __init__(self, r, pmk, offer):
        self.r, self.pmk, self.offer = r, pmk, offer
        self.nonce, self.counter, self.ptk = r.randbytes(32), 0, bytes(48)

    def message(self, info, data=b"", nonce=None, last=0, kck=None, counter=None):
        self.counter += 1
        return key_message(info, counter or self.counter, nonce or self.nonce, last, data,
                           (kck or self.ptk[:16]) if info & MIC else None)

    def derive(self, theirs):
        self.ptk = b"".join(pair_keys(self.pmk, AP, ME, self.nonce, theirs))

    def wrap(self, key, number, offer=None):
        return wrapped(self.ptk[16:32], (self.offer if offer is None else offer) + group_element(key, number))

    def signed(self, answer):
        return sign(answer, self.ptk[:16]) == answer


def library(folder):
    stub, out = pathlib.Path(folder, "test.c"), os.path.join(folder, "test.so")
    stub.write_text('''#include "ccmp.h"
#include "wpa_crypto.h"
void (*test_hmac)(const uint8_t *, uint32_t, const uint8_t *, uint32_t, uint8_t *);
void (*test_back)(const uint8_t *, uint8_t *);
void (*test_key)(uint32_t, const uint8_t *, uint32_t, uint64_t);
void hmac(const uint8_t *k, uint32_t n, const uint8_t *p, uint32_t m, uint8_t out[20]) { test_hmac(k, n, p, m, out); }
void back_begin(back_t *b, const uint8_t key[16]) { memcpy(b->key, key, 16); }
void back(back_t *b, uint8_t block[16]) { test_back(b->key, block); }
void ccmp_key(uint32_t i, const uint8_t *k, uint32_t n, uint64_t last) { test_key(i, k, n, last); }
void ccmp_forget(void) {}
void ccmp_select(uint32_t set) { (void)set; }
bool ccmp_heard(void) { return true; }
''')
    subprocess.run(["cc", "-shared", "-fPIC", "-Wall", "-Werror", "-DCYW_NET_BARE=1", "-DWPA_OF_TEST",
                    "-I", ROOT / "firmware/wifi", stub, ROOT / "firmware/wifi/wpa.c", ROOT / "firmware/wifi/wpa_parts.c", "-o", out], check=True)
    return ctypes.CDLL(out)


def main(folder):
    c, keys, r = library(folder), {}, random.Random(1)
    p, n = ctypes.c_void_p, ctypes.c_uint32

    @ctypes.CFUNCTYPE(None, p, n, p, n, p)
    def sha(key, key_bytes, at, size, out):
        ctypes.memmove(out, hmac.new(ctypes.string_at(key, key_bytes), ctypes.string_at(at, size), hashlib.sha1).digest(), 20)

    @ctypes.CFUNCTYPE(None, p, p)
    def back(key, block):
        d = Cipher(algorithms.AES(ctypes.string_at(key, 16)), modes.ECB()).decryptor()
        ctypes.memmove(block, d.update(ctypes.string_at(block, 16)), 16)

    @ctypes.CFUNCTYPE(None, n, p, n, ctypes.c_uint64)
    def set_key(which, key, size, last):
        keys[which] = ctypes.string_at(key, size), last
    for name, f in ("test_hmac", sha), ("test_back", back), ("test_key", set_key):
        p.in_dll(c, name).value = ctypes.cast(f, p).value

    c.wpa_ready.restype = ctypes.c_bool

    def say(message):  # encrypted as soon as there are keys
        out, new = ctypes.create_string_buffer(256), ctypes.c_bool()
        size = c.wpa_message(message, len(message), c.wpa_ready(), out, ctypes.byref(new))
        return out.raw[:size], new.value

    def begin(group=AES):
        keys.clear()
        pmk = r.randbytes(32)
        ap = AccessPoint(r, pmk, rsn(group, b"\x0c\0"))  # other abilities than ours
        c.wpa_pmk(pmk)
        c.wpa_begin(AP, ME, rsn(group), ap.offer)
        return ap

    def half(group=AES):  # messages 1 and 2
        ap = begin(group)
        answer, _ = say(ap.message(ACK | PAIRWISE))
        ap.derive(answer[17:49])
        return ap, answer

    c.wpa_seed(r.randbytes(32))
    nonces = set()
    ap = begin()
    c.wpa_forget()
    c.wpa_begin(AP, ME, rsn(AES), ap.offer)
    answer, _ = say(ap.message(ACK | PAIRWISE))
    ap.derive(answer[17:49])
    forgotten = not ap.signed(answer)
    ap.pmk = bytes(32)
    ap.derive(answer[17:49])
    ok("the key of the network can be forgotten", forgotten and ap.signed(answer))
    for group, size in (AES, 16), (TKIP, 32):
        ap, answer = half(group)
        nonces.add(answer[17:49])
        ok("message 2 proves the password", ap.signed(answer) and answer[99:] == rsn(group))
        key = r.randbytes(size)
        three = ACK | MIC | SECURE | ENCRYPTED | PAIRWISE | INSTALL
        answer, new = say(ap.message(three, ap.wrap(key, 1), last=0x123456789a))
        ok("message 3 gives the key for everybody, message 4 is right",
           new and ap.signed(answer) and len(answer) == 99 and keys == {GROUP + 1: (key, 0x123456789a)})
        c.wpa_install()
        ok("the key for us", keys[PAIR] == (ap.ptk[32:48], 0) and c.wpa_ready())
        key = r.randbytes(size)
        answer, new = say(ap.message(ACK | MIC | SECURE | ENCRYPTED, ap.wrap(key, 2, b""), last=7))
        ok("a new key for everybody", not new and ap.signed(answer) and keys[GROUP + 2] == (key, 7))
    ok("another random number each time", len(nonces) == 2)

    def refused(change=lambda m: m, group=AES, offer=None, **more):
        ap, _ = half(group)
        m = ap.message(three, ap.wrap(bytes(16), 1, offer), **more)
        return say(change(m)) == (b"", False) and not keys
    ok("a changed message 3", all(refused(lambda m: m[:i] + bytes([m[i] ^ 1]) + m[i + 1:]) for i in (6, 16, 20, 70, 81, 100, 130)))
    ok("another password", refused(kck=bytes(16)))
    ok("another random number than in message 1", refused(nonce=bytes(32)))
    ok("another offer than in the beacon", refused(offer=rsn(TKIP, b"\x0c\0")) and refused(offer=b""))
    ok("a key of the wrong kind", refused(group=TKIP))
    ap, _ = half()
    data = bytearray(ap.wrap(bytes(16), 1))
    data[20] ^= 1
    ok("a wrapped key that was changed, with the right proof",
       say(ap.message(three, bytes(data))) == (b"", False) and not keys)
    ap = begin()
    ok("message 3 without message 1", say(ap.message(three, ap.wrap(bytes(16), 1))) == (b"", False) and not keys)
    ap, _ = half()
    m = ap.message(three, ap.wrap(bytes(16), 1))
    ok("the same message again", say(m)[1] and say(m) == (b"", False))
    for _ in range(20000):  # must only not crash
        ap.counter += 1
        m = bytearray(ap.message(three, r.randbytes(r.randrange(40))))
        for _ in range(r.randrange(4)):
            m[r.randrange(len(m))] = r.randrange(256)
        say(bytes(m[:r.randrange(len(m) + 1)]))
    sys.exit(f"{bad} failed" if bad else 0)


with tempfile.TemporaryDirectory() as folder:
    main(folder)
