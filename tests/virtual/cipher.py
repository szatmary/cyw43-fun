"""Encryption of Wi-Fi frames for the access point of virtual boards, written from IEEE 802.11 and not from firmware/wifi:
CCMP (12.5.3), TKIP (12.5.2) and BIP (12.5.4). head: the 24 bytes of a data frame or of a management frame, or the 26 of a data
frame with a traffic class (QoS), which only CCMP takes here. number: of the frame, from 1."""
import struct, zlib
from functools import lru_cache
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.cmac import CMAC
try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import ARC4
except ImportError:  # before version 43
    from cryptography.hazmat.primitives.ciphers.algorithms import ARC4

HEAD, NUMBER, HIDDEN, EXTENDED = 24, 8, 0x40, 0x20
ccm = lru_cache(64)(lambda key: AESCCM(key, 8))


class Wrong(Exception):
    """A frame that is not genuine"""


# ---- CCMP -------------------------------------------------------------------------------------------------------

def head_bytes(frame):
    return HEAD + 2 if frame[0] & 0x8c == 0x88 else HEAD


def about(head, number):
    """Nonce, and what is proved but not hidden: without the bits that may change on the way"""
    managed = not head[0] & 0x0c
    qos = head_bytes(head) > HEAD
    proved = bytes([head[0] if managed else head[0] & 0x8f, head[1] & (0x47 if qos else 0xc7)]) + head[4:22] + bytes([head[22] & 15, 0])
    if qos:
        proved += bytes([head[24] & 15, 0])
    return bytes([head[24] & 15 if qos else 0x10 * managed]) + head[10:16] + number.to_bytes(6, "big"), proved


def ccmp_seal(key, head, number, content, slot=0):
    head = head[:1] + bytes([head[1] | HIDDEN]) + head[2:]
    n = number.to_bytes(6, "little")
    nonce, proved = about(head, number)
    return head + n[:2] + bytes([0, EXTENDED | slot << 6]) + n[2:] + ccm(key).encrypt(nonce, content, proved)


def ccmp_number(frame):
    """Of the frame, and the number of its key"""
    h = frame[head_bytes(frame):head_bytes(frame) + NUMBER]
    if len(h) < NUMBER or not h[3] & EXTENDED:
        raise Wrong("no CCMP header")
    return int.from_bytes(h[:2] + h[4:], "little"), h[3] >> 6


def ccmp_open(key, frame):
    nonce, proved = about(frame, ccmp_number(frame)[0])
    try:
        return ccm(key).decrypt(nonce, frame[head_bytes(frame) + NUMBER:], proved)
    except InvalidTag:
        raise Wrong("wrong proof") from None


# ---- BIP, for management frames to everybody ----------------------------------------------------------------------

def cmac(key, data):
    c = CMAC(algorithms.AES(key))
    c.update(data)
    return c.finalize()


def bip_seal(key, head, number, content, slot):
    content += struct.pack("<BBH", 76, 16, slot) + number.to_bytes(6, "little")
    return head + content + cmac(key, head[:1] + bytes([head[1] & 0xc7]) + head[4:22] + content + bytes(8))[:8]


# ---- TKIP -------------------------------------------------------------------------------------------------------

def rc4(key, data):
    return Cipher(ARC4(key), None).encryptor().update(data)


def michael(key, data):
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


def times(a, b):
    """In the field of AES"""
    p = 0
    while b:
        p ^= a * (b & 1)
        a, b = a << 1 ^ (a >> 7) * 0x11b, b >> 1
    return p


def box():
    """The S-box of AES, each value times 2 in the upper and times 3 in the lower byte"""
    for x in range(256):
        y = next((y for y in range(256) if times(x, y) == 1), 0)
        s = 0x63
        for turn in range(5):
            s ^= (y << turn | y >> 8 - turn) & 255
        yield times(s, 2) << 8 | times(s, 3)


SBOX = tuple(box())


def swap(x):
    low = SBOX[x >> 8]
    return SBOX[x & 255] ^ (low >> 8 | (low & 255) << 8)


def turned(x):
    return x >> 1 | (x & 1) << 15


@lru_cache(16)
def phase1(key, sender, high):
    k, p = struct.unpack("<8H", key), [high & 0xffff, high >> 16, *struct.unpack("<3H", sender)]
    for i in range(8):
        for j in range(5):
            p[j] = p[j] + swap(p[j - 1] ^ k[(2 * j & 7) + (i & 1)]) & 0xffff
        p[4] = p[4] + i & 0xffff
    return p


def tkip_mix(key, sender, number):
    """The key of RC4 for one frame"""
    low, k = number & 0xffff, struct.unpack("<8H", key)
    p = phase1(key, sender, number >> 16)
    p = [*p, p[4] + low & 0xffff]
    for j in range(6):
        p[j] = p[j] + swap(p[j - 1] ^ k[j]) & 0xffff
    for j in range(6):
        p[j] = p[j] + turned(p[j - 1] ^ (k[6 + j] if j < 2 else 0)) & 0xffff
    return bytes([low >> 8, (low >> 8 | 0x20) & 0x7f, low & 255, (p[5] ^ k[0]) >> 1 & 255]) + struct.pack("<6H", *p)


def tkip_seal(key, head, number, content, slot=0, proof=None):
    """From the access point: bytes 16 to 23 of the key are its half for Michael. proof: another one than the right one"""
    head = head[:1] + bytes([head[1] | HIDDEN]) + head[2:]
    n = number.to_bytes(6, "little")
    text = content + (proof or michael(key[16:24], head[4:10] + head[16:22] + bytes(4) + content))
    own = tkip_mix(key[:16], head[10:16], number)
    return head + own[:3] + bytes([EXTENDED | slot << 6]) + n[2:] + rc4(own, text + zlib.crc32(text).to_bytes(4, "little"))
