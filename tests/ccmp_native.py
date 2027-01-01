"""Encryption of Wi-Fi frames on the PC:  python tests/ccmp_native.py     needs clang or gcc and the package cryptography
examples/wifi_bare/ccmp.c as modules/net/bare has it in the chip, with modules/wifi_mac/mac_ccm.h. The AES-CCM of
cryptography makes the frames. Checked: opening, numbers, changed frames, and that a key that comes again starts nothing anew."""

import ctypes, os, pathlib, random, subprocess, sys, tempfile
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM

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


def main(folder):
    stub = pathlib.Path(folder, "test.c")
    stub.write_text('''#include "mac_ccm.h"
void (*aes)(const uint8_t *key, uint8_t *block);
int mac_keys, mac_number;
void mac_aes_key(mac_aes_t *k, const uint8_t key[16]) { memcpy(k->schedule, key, 16); }
void mac_aes(const mac_aes_t *k, uint8_t *block) { aes((const uint8_t *)k->schedule, block); }
void key(const uint8_t k[16], uint32_t number) { mac_keys++, mac_number = number; }
''')
    library = os.path.join(folder, "test.so")
    subprocess.run(["cc", "-shared", "-fPIC", "-Wall", "-Werror", "-DCYW_NET_BARE=1", "-DMAC_AES_OF_TEST",
                    "-I", ROOT / "modules/wifi_mac", "-I", ROOT / "examples/wifi_bare", stub,
                    ROOT / "examples/wifi_bare/ccmp.c", "-o", library], check=True)
    c = ctypes.CDLL(library)
    block = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p)

    @block
    def aes(key, at):
        e = Cipher(algorithms.AES(ctypes.string_at(key, 16)), modes.ECB()).encryptor()
        ctypes.memmove(at, e.update(ctypes.string_at(at, 16)), 16)
    ctypes.c_void_p.in_dll(c, "aes").value = ctypes.cast(aes, ctypes.c_void_p).value
    c.ccmp_key.argtypes = [ctypes.c_uint32, ctypes.c_char_p, ctypes.c_uint64]

    def open_(frame, opened=0):
        b = ctypes.create_string_buffer(frame, len(frame))
        n = c.ccmp_open(b, len(frame), opened)
        return None if n < 0 else b.raw[32:32 + n]
    r = random.Random(1)
    pair, group, other = r.randbytes(16), r.randbytes(16), r.randbytes(16)
    ok("nothing opens without a key", open_(seal(pair, header(), 1, b"x" * 20)) is None)
    c.ccmp_key(PAIR, pair, 0)
    c.ccmp_key(GROUP + 2, group, 1000)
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
    c.ccmp_key(PAIR, pair, 0)
    c.ccmp_seal(f, 10)
    ok("the same key again starts nothing anew", first[0] == 2 and f.raw[24] == 3 and open_(frame) is None
       and ctypes.c_int.in_dll(c, "mac_keys").value == 1)
    c.ccmp_key(PAIR, other, 0)
    c.ccmp_seal(f, 10)
    ok("another one does", f.raw[24] == 1 and open_(seal(other, header(), 1, b"y")) == b"y")
    c.ccmp_forget()
    ok("forgotten", open_(seal(other, header(), 2, b"y")) is None)
    sys.exit(f"{bad} failed" if bad else 0)


with tempfile.TemporaryDirectory() as folder:
    main(folder)
