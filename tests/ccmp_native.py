"""Encryption of Wi-Fi frames on the PC:  python tests/ccmp_native.py     needs clang or gcc and the package cryptography
firmware/wifi/ccmp.c as firmware/wifi has it in the chip, with firmware/radio/mac_ccm.h. The AES-CCM of
cryptography makes the frames. Checked: opening, numbers, changed frames, and that a key that comes again starts nothing anew.
The same for TKIP of tkip.c, with the RC4 of cryptography, and the examples of IEEE 802.11 for the rest."""

import ctypes, os, pathlib, random, struct, subprocess, sys, tempfile, zlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import ARC4
except ImportError:  # before version 43
    from cryptography.hazmat.primitives.ciphers.algorithms import ARC4

ROOT = pathlib.Path(__file__).resolve().parent.parent
PAIR, GROUP, HIDDEN = 0, 1, 0x40
bad = 0


def ok(name, good):
    global bad
    bad += not good
    print("ok  " if good else "FAIL", name)


def header(group=False, flags=2, sequence=5):
    to = b"\x01\0\x5e\0\0\xfb" if group else b"\x02abcde"
    return bytes([8, flags | HIDDEN, 0x3a, 1]) + to + b"\x10APAPA" + b"\x20FROMF" + (sequence << 4).to_bytes(2, "little")


def seal(key, head, number, content, slot=0):
    n = number.to_bytes(6, "big")
    about = bytes([head[0] & 0x8F, head[1] & 0xC7]) + head[4:22] + bytes([head[22] & 15, 0])
    ccmp = bytes([n[5], n[4], 0, 0x20 | slot << 6, n[3], n[2], n[1], n[0]])
    return head + ccmp + AESCCM(key, 8).encrypt(b"\0" + head[10:16] + n, content, about)


def rc4(key, data):
    return Cipher(ARC4(key), None).encryptor().update(data)


def michael(key, data):
    """IEEE 802.11, 12.5.2.3"""
    l, r = struct.unpack("<II", key)
    data += b"\x5a" + bytes(4 + -(len(data) + 5) % 4)
    for m, in struct.iter_unpack("<I", data):
        l ^= m
        r ^= (l << 17 | l >> 15) & 0xffffffff
        l = l + r & 0xffffffff
        r ^= (l & 0xff00ff00) >> 8 | (l & 0xff00ff) << 8
        l = l + r & 0xffffffff
        r ^= (l << 3 | l >> 29) & 0xffffffff
        l = l + r & 0xffffffff
        r ^= (l >> 2 | l << 30) & 0xffffffff
        l = l + r & 0xffffffff
    return struct.pack("<II", l, r)


def tkip_checks(c):
    def mix(key, sender, number):
        out = ctypes.create_string_buffer(16)
        c.tkip_mix(key, sender, ctypes.c_uint32(number >> 16), ctypes.c_uint16(number), out)
        return out.raw

    def seal_tkip(key, head, number, content, slot=1, forged=False):
        n = number.to_bytes(6, "little")
        about = bytes([n[1], (n[1] | 0x20) & 0x7f, n[0], 0x20 | slot << 6]) + n[2:]
        proof = michael(key[16:24], head[4:10] + head[16:22] + bytes(4) + content)
        text = content + (bytes(8) if forged else proof)
        return head + about + rc4(mix(key[:16], head[10:16], number), text + zlib.crc32(text).to_bytes(4, "little"))

    def open_(frame):
        b = ctypes.create_string_buffer(frame, len(frame))
        n = c.ccmp_open(b, len(frame), 0)
        return None if n < 0 else b.raw[32:32 + n]
    key = bytes(range(16))
    sender = bytes.fromhex("102233445566")
    ok("TKIP: keys of the standard", mix(key, sender, 0).hex() == "00200033ea8d2f60ca6d1374234a660b"
       and mix(key, sender, 1).hex() == "00200190ffdc314389a9d9d074fd20aa")
    chain, good, out = bytes(8), True, ctypes.create_string_buffer(8)
    for text, result in ((b"", "82925c1ca1d130b8"), (b"M", "434721ca40639b3f"), (b"Mi", "e8f9becae97e5d29"),
                         (b"Mic", "90038fc6cf13c1db"), (b"Mich", "d55e100510128986"), (b"Michael", "0a942b124ecaa546")):
        c.tkip_michael(chain, None, text, len(text), out)
        good &= out.raw.hex() == result == michael(chain, text).hex()
        chain = out.raw
    ok("TKIP: Michael of the standard", good)
    r = random.Random(2)
    group, pair, h = r.randbytes(32), r.randbytes(32), header(True)
    c.ccmp_forget()
    c.ccmp_key(GROUP + 1, group, 32, 0xfff0)
    number, good = 0xfff0, True
    for size in [*range(40), 255, 511, 1508]:
        number += r.randrange(1, 1 << 15)
        content = r.randbytes(size)
        good &= open_(seal_tkip(group, h, number, content)) == content
    ok("TKIP: frames of all sizes open", good)
    frame = seal_tkip(group, h, number + 1, b"content!" * 5)
    ok("TKIP: a changed frame does not", all(open_(frame[:i] + bytes([frame[i] ^ 1]) + frame[i + 1:]) is None
                                            for i in (10, 24, 26, 28, 32, 50, len(frame) - 1)))
    ok("TKIP: nor one that is too short", all(open_(frame[:n]) is None for n in range(24, 44)))
    ok("TKIP: each number once", open_(frame) == b"content!" * 5 and open_(frame) is None
       and open_(seal_tkip(group, h, number, b"old")) is None)
    c.ccmp_key(GROUP + 1, group, 32, 0)
    ok("TKIP: the same key again starts nothing anew", open_(frame) is None)
    c.ccmp_key(PAIR, pair, 32, 0)
    ok("TKIP: never for us alone", open_(seal_tkip(pair, header(), 1, b"x", 0)) is None)
    other = r.randbytes(32)
    c.ccmp_key(GROUP + 2, other, 32, 0)
    ok("TKIP: two group keys while they change", open_(seal_tkip(other, h, 1, b"new", 2)) == b"new"
       and open_(seal_tkip(group, h, number + 2, b"still")) == b"still")
    aes = r.randbytes(16)
    c.ccmp_key(GROUP + 2, aes, 16, 0)
    ok("TKIP: AES after it in the same place", open_(seal(aes, h, 1, b"aes", 2)) == b"aes"
       and open_(seal_tkip(other, h, 9, b"x", 2)) is None)
    ok("TKIP: one forgery changes nothing", open_(seal_tkip(group, h, number + 3, b"bad", forged=True)) is None
       and open_(seal_tkip(group, h, number + 3, b"good")) == b"good")
    ok("TKIP: after two the key is off", open_(seal_tkip(group, h, number + 4, b"bad", forged=True)) is None
       and open_(seal_tkip(group, h, number + 5, b"good")) is None)


def main(folder):
    stub = pathlib.Path(folder, "test.c")
    stub.write_text('''#include "mac_ccm.h"
void (*aes)(const uint8_t *key, uint8_t *block);
int mac_keys, mac_number, mac_sum;
void mac_aes_key(mac_aes_t *k, const uint8_t key[16]) { memcpy(k->schedule, key, 16); }
void mac_aes(const mac_aes_t *k, uint8_t *block) { aes((const uint8_t *)k->schedule, block); }
void key(const uint8_t k[16], uint32_t number) {
    mac_keys++, mac_number = number, mac_sum = 0;
    for (int i = 0; i < 16; i++)
        mac_sum += k[i];
}
''')
    library = os.path.join(folder, "test.so")
    subprocess.run(["cc", "-shared", "-fPIC", "-Wall", "-Werror", "-DCYW_NET_BARE=1", "-DMAC_AES_OF_TEST",
                    "-I", ROOT / "firmware/radio", "-I", ROOT / "firmware/wifi", stub,
                    ROOT / "firmware/wifi/ccmp.c",
                    ROOT / "firmware/wifi/tkip.c", "-o", library], check=True)
    c = ctypes.CDLL(library)
    block = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p)

    @block
    def aes(key, at):
        e = Cipher(algorithms.AES(ctypes.string_at(key, 16)), modes.ECB()).encryptor()
        ctypes.memmove(at, e.update(ctypes.string_at(at, 16)), 16)
    ctypes.c_void_p.in_dll(c, "aes").value = ctypes.cast(aes, ctypes.c_void_p).value
    c.ccmp_key.argtypes = [ctypes.c_uint32, ctypes.c_char_p, ctypes.c_uint32, ctypes.c_uint64]

    def open_(frame, opened=0):
        b = ctypes.create_string_buffer(frame, len(frame))
        n = c.ccmp_open(b, len(frame), opened)
        return None if n < 0 else b.raw[32:32 + n]
    r = random.Random(1)
    pair, group, other = r.randbytes(16), r.randbytes(16), r.randbytes(16)
    ok("nothing opens without a key", open_(seal(pair, header(), 1, b"x" * 20)) is None)
    c.ccmp_key(PAIR, pair, 16, 0)
    c.ccmp_key(GROUP + 2, group, 16, 1000)
    number, good = 0, True
    for size in [*range(1, 60), 255, 256, 400, 472, 1508]:
        number += r.randrange(1, 1 << 24)
        content = r.randbytes(size)
        good &= open_(seal(pair, header(sequence=size), number, content)) == content
    ok("frames of all sizes open", good)
    frame = seal(pair, header(), number + 1, b"content!" * 5)
    ok("a changed frame does not", all(open_(frame[:i] + bytes([frame[i] ^ 1]) + frame[i + 1:]) is None
                                       for i in (4, 10, 16, 24, 31, 32, 50, len(frame) - 1)))
    ok("nor one without a proof", open_(frame[:39]) is None and open_(frame[:24]) is None)
    ok("the retry bit may change", open_(frame[:1] + bytes([frame[1] | 8]) + frame[2:]) == b"content!" * 5)
    ok("a repeated one does not open", open_(frame) is None)
    ok("nor with an older number", open_(seal(pair, header(), number, b"old")) is None)
    ok("group key", open_(seal(group, header(True), 1000, b"old", 2)) is None
       and open_(seal(group, header(True), 1001, b"new", 2)) == b"new"
       and open_(seal(pair, header(True), number + 9, b"with the other key", 2)) is None)
    now = ctypes.c_int.in_dll(c, "mac_number").value
    ok("opened by the MAC", open_(seal(pair, header(), number + 2, b"x"), now) is not None
       and open_(seal(pair, header(), number + 2, b"x"), now) is None
       and open_(seal(pair, header(), number + 3, b"x"), now + 1) is None)
    f = ctypes.create_string_buffer(1552)
    c.ccmp_seal(f, 10), c.ccmp_seal(f, 10)
    first = f.raw[24:32]
    c.ccmp_key(PAIR, pair, 16, 0)
    c.ccmp_seal(f, 10)
    ok("the same key again starts nothing anew", first[0] == 2 and f.raw[24] == 3 and open_(frame) is None
       and ctypes.c_int.in_dll(c, "mac_keys").value == 1)
    c.ccmp_key(PAIR, other, 16, 0)
    c.ccmp_seal(f, 10)
    ok("another one does", f.raw[24] == 1 and open_(seal(other, header(), 1, b"y")) == b"y")
    c.ccmp_forget()
    ok("forgotten, also by the MAC", open_(seal(other, header(), 2, b"y")) is None
       and not ctypes.c_int.in_dll(c, "mac_number").value and not ctypes.c_int.in_dll(c, "mac_sum").value)
    tkip_checks(c)
    sys.exit(f"{bad} failed" if bad else 0)


with tempfile.TemporaryDirectory() as folder:
    main(folder)
