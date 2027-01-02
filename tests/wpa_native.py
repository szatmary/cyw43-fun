"""Keys of WPA2 and WPA3 on the PC:  python tests/wpa_native.py     needs clang or gcc and the package cryptography
firmware/wifi/wpa.c, protect.c and cmac.c as the chip has them. The messages of the access point are made by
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
                          pair_keys, protect_element, sign, wrapped)
from cipher import bip_seal

PAIR, GROUP = 0, 1
AP, ME = bytes.fromhex("02aabbccdd01"), bytes.fromhex("021122334455")
bad = 0


def ok(what, good):
    global bad
    bad += not good
    print("%-4s %s" % ("ok" if good else "FAIL", what))


RSNX = b"\xf4\1\x20"


def rsn(group, abilities=b"\0\0", way=b"\2"):
    suite = b"\0\x0f\xac"
    body = b"\1\0" + suite + bytes([group]) + b"\1\0" + suite + b"\4" + b"\1\0" + suite + way + abilities
    return bytes([48, len(body)]) + body


class AccessPoint:
    def __init__(self, r, pmk, offer, wpa3=False):
        self.r, self.pmk, self.offer, self.wpa3 = r, pmk, offer, wpa3
        self.nonce, self.counter, self.ptk = r.randbytes(32), 0, bytes(48)

    def message(self, info, data=b"", nonce=None, last=0, kck=None, counter=None, version=None):
        self.counter += 1
        return key_message(info, counter or self.counter, nonce or self.nonce, last, data,
                           (kck or self.ptk[:16]) if info & MIC else None, self.wpa3, version)

    def derive(self, theirs):
        self.ptk = b"".join(pair_keys(self.pmk, AP, ME, self.nonce, theirs, self.wpa3))

    def wrap(self, key, number, offer=None):
        return wrapped(self.ptk[16:32], (self.offer if offer is None else offer) + group_element(key, number))

    def signed(self, answer):
        return sign(answer, self.ptk[:16]) == answer


def library(folder):
    stub, out = pathlib.Path(folder, "test.c"), os.path.join(folder, "test.so")
    stub.write_text('''#include "ccmp.h"
#include "mac_ccm.h"
#include "wpa.h"
#include "wpa_crypto.h"
void (*test_aes)(const uint8_t *, uint8_t *);
void mac_aes_key(mac_aes_t *k, const uint8_t key[16]) { memcpy(k->schedule, key, 16); }
void mac_aes(const mac_aes_t *k, uint8_t *block) { test_aes((const uint8_t *)k->schedule, block); }
void test_begin(const uint8_t *ap, const uint8_t *me, const uint8_t *ours, uint32_t n, const uint8_t *offer, const uint8_t *more, bool wpa3) {
    wpa_join_t j = {.way = wpa3 ? WPA3 : WPA2, .protects = wpa3, .ours_bytes = n};
    memcpy(j.ap, ap, 6), memcpy(j.me, me, 6), memcpy(j.ours, ours, n), memcpy(j.offer, offer, 2 + offer[1]), memcpy(j.offer_more, more, 2 + more[1]);
    wpa_begin(&j);
}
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
    subprocess.run(["cc", "-shared", "-fPIC", "-Wall", "-Werror", "-DCYW_NET_BARE=1", "-DWPA_OF_TEST", "-DMAC_AES_OF_TEST",
                    "-I", ROOT / "firmware/wifi", "-I", ROOT / "firmware/radio", "-I", ROOT / "firmware/crypto", stub,
                    *(ROOT / f"firmware/wifi/{f}.c" for f in ("wpa", "wpa_parts", "kdf", "cmac", "protect")), ROOT / "firmware/crypto/sha256.c",
                    ROOT / "firmware/crypto/monocypher.c", ROOT / "tests/sha256_blocks.c", "-o", out], check=True)
    return ctypes.CDLL(out)


def wpa3(c, r, keys, say, start, three):
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")  # RFC 4493, 4
    text = bytes.fromhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411")
    for size, right in (0, "bb1d6929e95937287fa37d129b756746"), (16, "070a16b46b4d4144f79bdd9dd04a287c"), (40, "dfa66747de9ae63030ca32611497c827"):
        for head in range(size + 1):
            out = ctypes.create_string_buffer(16)
            c.cmac(key, text, head, text[head:size], size - head, out)
            if out.raw.hex() != right:
                ok("AES-CMAC of %d and %d bytes" % (head, size - head), False)
    ok("AES-CMAC", True)
    c.protect_proved.restype = ctypes.c_bool
    ours, offer = rsn(AES, b"\xc0\0", b"\x08") + RSNX, rsn(AES, b"\x8c\0", b"\x08")

    def half():
        keys.clear()
        pmk = r.randbytes(32)
        ap = AccessPoint(r, pmk, offer, True)
        c.wpa_pmk(pmk)
        start(ap, ours, RSNX)
        answer, _ = say(ap.message(ACK | PAIRWISE))
        ap.derive(answer[17:49])
        return ap, answer

    def three_of(ap, parts=None, **more):
        content = (offer + RSNX if parts is None else parts) + group_element(bytes(16), 1) + more.pop("protects", protect_element(key, 4, 5))
        return ap.message(three, wrapped(ap.ptk[16:32], content), **more)
    ap, answer = half()
    ok("WPA3: message 2", ap.signed(answer) and answer[99:] == ours and answer[6] & 7 == 0)
    answer, new = say(three_of(ap))
    ok("WPA3: message 3 and 4", new and ap.signed(answer) and keys[GROUP + 1] == (bytes(16), 0))
    c.wpa_install()
    ok("WPA3: the key for us", keys[PAIR] == (ap.ptk[32:48], 0))

    def refused(**more):
        ap, _ = half()
        return say(three_of(ap, **more)) == (b"", False) and not keys
    ok("WPA3: without the key for protected frames", refused(protects=b"") and refused(protects=protect_element(key, 2, 0)))
    ok("WPA3: RSNX not as in the beacon", refused(parts=offer) and refused(parts=offer + b"\xf4\1\0"))
    ok("WPA3: RSN not as in the beacon", refused(parts=rsn(AES, b"\x8c\0", b"\2") + RSNX) and refused(parts=RSNX))
    ap, _ = half()
    ap.wpa3 = False
    ok("WPA3: a message as in WPA2", say(three_of(ap)) == (b"", False))
    ap, _ = half()
    say(three_of(ap))

    def proved(number, k=key, slot=4, change=None, kind=0xc0, flags=0):
        f = bytearray(bip_seal(k, bytes([kind, 0, 0, 0]) + b"\xff" * 6 + AP * 2 + b"\0\0", number, b"\2\0", slot))
        f[1] |= flags
        if change is not None:
            f[change] ^= 1
        return c.protect_proved(ctypes.create_string_buffer(bytes(f), len(f)), len(f))
    ok("protected to everybody", not proved(5) and proved(6) and not proved(6) and proved(8, flags=0x38) and not proved(7))
    ok("protected, and changed", not any(proved(9, change=i) for i in range(44) if i not in (2, 3, 22, 23) and i != 1))
    ok("protected with another key", not proved(9, bytes(16)) and not proved(9, slot=5) and not proved(9, slot=6) and proved(9))
    ap.counter += 1
    say(ap.message(ACK | MIC | SECURE | ENCRYPTED, wrapped(ap.ptk[16:32], group_element(key, 2) + protect_element(bytes(16), 5, 0))))
    ok("a new key for protected frames", proved(1, bytes(16), 5) and proved(10))
    say(ap.message(ACK | MIC | SECURE | ENCRYPTED, wrapped(ap.ptk[16:32], group_element(key, 2) + protect_element(bytes(16), 5, 0))))
    ok("the same key again does not start its numbers again", not proved(1, bytes(16), 5) and proved(2, bytes(16), 5))
    content = wrapped(ap.ptk[16:32], group_element(key, 1))
    answer, _ = say(ap.message(ACK | MIC | SECURE | ENCRYPTED, content, version=3))
    ok("WPA3: a new key for everybody with the version 3", ap.signed(answer) and answer[6] & 7 == 3 and keys[GROUP + 1] == (key, 0))
    ok("WPA3: not the other messages, and no other version", say(ap.message(ACK | PAIRWISE, version=3)) == (b"", False)
       and say(ap.message(ACK | MIC | SECURE | ENCRYPTED, content, version=2)) == (b"", False))
    c.protect_forget()
    ok("no keys", not proved(99) and not proved(99, bytes(16)))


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

    @ctypes.CFUNCTYPE(None, p, p)
    def aes(key, block):
        e = Cipher(algorithms.AES(ctypes.string_at(key, 16)), modes.ECB()).encryptor()
        ctypes.memmove(block, e.update(ctypes.string_at(block, 16)), 16)

    @ctypes.CFUNCTYPE(None, n, p, n, ctypes.c_uint64)
    def set_key(which, key, size, last):
        keys[which] = ctypes.string_at(key, size), last
    for name, f in ("test_hmac", sha), ("test_back", back), ("test_aes", aes), ("test_key", set_key):
        p.in_dll(c, name).value = ctypes.cast(f, p).value

    c.wpa_ready.restype = ctypes.c_bool

    def say(message):  # encrypted as soon as there are keys
        out, new = ctypes.create_string_buffer(256), ctypes.c_bool()
        size = c.wpa_message(message, len(message), c.wpa_ready(), out, ctypes.byref(new))
        return out.raw[:size], new.value

    def start(ap, ours, more=b"\0\0"):
        c.test_begin(AP, ME, ours, len(ours), ap.offer, more, ctypes.c_bool(ap.wpa3))

    def begin(group=AES):
        keys.clear()
        pmk = r.randbytes(32)
        ap = AccessPoint(r, pmk, rsn(group, b"\x0c\0"))  # other abilities than ours
        c.wpa_pmk(pmk)
        start(ap, rsn(group))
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
    start(ap, rsn(AES))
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
    wpa3(c, r, keys, say, start, three)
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
