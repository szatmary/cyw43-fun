"""Keys of WPA2 on the PC:  python tests/wpa_native.py     needs clang or gcc and the package cryptography
firmware/wifi/wpa.c as firmware/wifi has it in the chip. The access point is written here from IEEE 802.11, with
the HMAC of Python and the key wrap of cryptography."""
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
from cryptography.hazmat.primitives.keywrap import aes_key_wrap

ROOT = pathlib.Path(__file__).resolve().parent.parent
PAIR, GROUP = 0, 1
ACK, MIC, SECURE, ENCRYPTED, PAIRWISE, INSTALL = 0x80, 0x100, 0x200, 0x1000, 8, 0x40
AES, TKIP = 4, 2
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


def sign(message, kck):
    return message[:81] + hmac.new(kck, message, hashlib.sha1).digest()[:16] + message[97:]


class AccessPoint:
    def __init__(self, r, pmk, offer):
        self.r, self.pmk, self.offer = r, pmk, offer
        self.nonce, self.counter, self.ptk = r.randbytes(32), 0, bytes(48)

    def message(self, info, data=b"", nonce=None, last=0, kck=None, counter=None):
        self.counter += 1
        m = bytes([2, 3]) + (95 + len(data)).to_bytes(2, "big") + b"\2" + (info | 2).to_bytes(2, "big") + b"\0\x10"
        m += (counter or self.counter).to_bytes(8, "big") + (nonce or self.nonce) + bytes(16)
        m += last.to_bytes(6, "little") + bytes(2) + bytes(8) + bytes(16) + len(data).to_bytes(2, "big") + data
        return sign(m, kck or self.ptk[:16]) if info & MIC else m

    def derive(self, theirs):
        content = min(AP, ME) + max(AP, ME) + min(self.nonce, theirs) + max(self.nonce, theirs)
        out = b"".join(hmac.new(self.pmk, b"Pairwise key expansion\0" + content + bytes([i]), hashlib.sha1).digest()
                       for i in range(3))
        self.ptk = out[:48]

    def wrap(self, key, number, offer=None):
        data = (self.offer if offer is None else offer) + bytes([0xdd, 6 + len(key)]) + b"\0\x0f\xac\1"
        data += bytes([number, 0]) + key
        if len(data) % 8:
            data += b"\xdd" + bytes(-len(data) - 1 & 7)
        return aes_key_wrap(self.ptk[16:32], data)

    def signed(self, answer):
        return sign(answer[:81] + bytes(16) + answer[97:], self.ptk[:16]) == answer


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
''')
    subprocess.run(["cc", "-shared", "-fPIC", "-Wall", "-Werror", "-DCYW_NET_BARE=1", "-DWPA_OF_TEST",
                    "-I", ROOT / "firmware/wifi", stub, ROOT / "firmware/wifi/wpa.c", "-o", out], check=True)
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

    def say(message):
        out, new = ctypes.create_string_buffer(256), ctypes.c_bool()
        size = c.wpa_message(message, len(message), out, ctypes.byref(new))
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
        ok("the key for us", keys[PAIR] == (ap.ptk[32:48], 0) and ctypes.c_bool.in_dll(c, "wpa_ready").value)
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
