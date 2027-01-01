"""HomeKit on Bluetooth LE for the controller of homekit_controller.py, apart from the C code.

Link() gets something that moves the values of GATT: read(iid) and write(iid, bytes), where iid is HomeKit's number of a
characteristic, and the numbers {(service type, characteristic type): (service iid, iid)}.
"""

import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from homekit_controller import (
    METHOD, PUBLIC_KEY, RAW, SEALED, STATE, derive, nonce, parse_tlv, reply_of, tlv,
)  # fmt: skip

READ_SIGNATURE, WRITE, READ, TIMED_WRITE, EXECUTE_WRITE, READ_SERVICE, CONFIGURE, CONFIGURE_PROTOCOL = range(1, 9)
GOOD, UNSUPPORTED, WRONG_NUMBER, NOT_SECURED, INVALID = 0, 1, 4, 5, 6
VALUE, TIME, WITH_REPLY = 1, 8, 9
SESSION = 14
PROTOCOL = 0xA2, 0xA5
PATHS = {"/pair-setup": (0x55, 0x4C), "/pair-verify": (0x55, 0x4E), "/pairings": (0x55, 0x50)}


def derive_salted(secret, salt, info):
    return HKDF(hashes.SHA512(), 32, salt, info.encode()).derive(secret)


class Status(Exception):
    """The accessory has answered a request with an error."""


class Link:
    def __init__(self, gatt, numbers, part=512):
        self.gatt, self.numbers, self.part = gatt, numbers, part
        self.keys = self.shared = None
        self.sent = self.received = self.number = 0

    def put(self, iid, data):
        if self.keys:
            data = ChaCha20Poly1305(self.keys[1]).encrypt(nonce(struct.pack("<Q", self.sent)), data, None)
            self.sent += 1
        self.gatt.write(iid, data)

    def get(self, iid):
        data = self.gatt.read(iid)
        if self.keys:
            data = ChaCha20Poly1305(self.keys[0]).decrypt(nonce(struct.pack("<Q", self.received)), data, None)
            self.received += 1
        return data

    def ask(self, opcode, iid, body=b"", at=None):
        """The body of the reply. at: the characteristic that carries the request, if it is not for itself."""
        at, self.number = at or iid, (self.number + 1) % 256
        most = self.part - (16 if self.keys else 0)
        head = struct.pack("<BBBH", 0, opcode, self.number, iid) + (struct.pack("<H", len(body)) if body else b"")
        self.put(at, head + body[: most - len(head)])
        for i in range(most - len(head), len(body), most - 2):
            self.put(at, bytes([0x80, self.number]) + body[i : i + most - 2])
        reply = self.get(at)
        assert reply[:2] == bytes([2, self.number]), reply
        if reply[2]:
            assert len(reply) == 3
            raise Status(reply[2])
        bytes_left, out = (struct.unpack("<H", reply[3:5])[0], reply[5:]) if len(reply) > 3 else (0, b"")
        while len(out) < bytes_left:
            more = self.get(at)
            assert more[:2] == bytes([0x82, self.number]) and len(more) > 2
            out += more[2:]
        assert len(out) == bytes_left
        return out

    def pairing(self, path, *items):
        iid = self.numbers[PATHS[path]][1]
        if path != "/pairings":
            self.keys = None
        return dict(parse_tlv(self.ask(WRITE, iid, tlv((VALUE, tlv(*items)), (WITH_REPLY, 1)))))[VALUE]

    def read(self, iid):
        return dict(parse_tlv(self.ask(READ, iid)))[VALUE]

    def write(self, iid, value):
        assert self.ask(WRITE, iid, tlv((VALUE, value))) == b""

    def write_timed(self, iid, value, tenths=10, between=lambda: None):
        assert self.ask(TIMED_WRITE, iid, tlv((VALUE, value), (TIME, tenths))) == b""
        between()
        assert self.ask(EXECUTE_WRITE, iid) == b""

    def signature(self, iid):
        return dict(parse_tlv(self.ask(READ_SIGNATURE, iid)))

    def service(self, service, at):
        return dict(parse_tlv(self.ask(READ_SERVICE, service, at=at)))

    def configure(self, iid, *items):
        return dict(parse_tlv(self.ask(CONFIGURE, iid, tlv(*items))))

    def configure_protocol(self, *items):
        service, at = self.numbers[PROTOCOL]
        return dict(parse_tlv(self.ask(CONFIGURE_PROTOCOL, service, tlv(*items), at=at)))


def session_of(shared):
    return derive(shared, "Pair-Verify-ResumeSessionID")[:8]


def resume(link, shared, session, spoil=False):
    """Pair-resume. Returns the number of the next session. KeyError: the accessory wants pair-verify instead."""
    ours = X25519PrivateKey.generate().public_key().public_bytes(*RAW)
    key = derive_salted(shared, ours + session, "Pair-Resume-Request-Info")
    tag = ChaCha20Poly1305(key).encrypt(nonce(b"PR-Msg01"), b"x" * spoil, None)[-16:]
    items = (STATE, 1), (METHOD, 6), (PUBLIC_KEY, ours), (SESSION, session), (SEALED, tag)
    t = reply_of(link.pairing("/pair-verify", *items), 2)
    session = t[SESSION]
    key = derive_salted(shared, ours + session, "Pair-Resume-Response-Info")
    assert ChaCha20Poly1305(key).decrypt(nonce(b"PR-Msg02"), t[SEALED], None) == b""
    assert t[METHOD] == b"\6"
    link.shared = derive_salted(shared, ours + session, "Pair-Resume-Shared-Secret-Info")
    names = "Control-Read-Encryption-Key", "Control-Write-Encryption-Key"
    link.keys = [derive(link.shared, "Control-Salt", n) for n in names]
    link.sent = link.received = 0
    return session


# ---- Without a connection ------------------------------------------------------------------------


def parse_air(data):
    """{type: value} of an advertisement."""
    out = {}
    while data:
        n = data[0]
        assert 0 < n < len(data)
        out[data[1]] = data[2 : n + 1]
        data = data[n + 1 :]
    return out


def regular(data):
    m = parse_air(data)[0xFF]
    assert m[:3] == b"\x4c\x00\x06" and m[3] == 0x20 + len(m) - 4, m.hex()
    names = "unpaired", "device", "category", "state", "configuration", "version"
    return dict(zip(names, struct.unpack("<B6sHHBB", m[4:17]))) | {"hash": m[17:]}


def broadcast(data, key, state):
    """iid and value of an encrypted one. state: the number it must have."""
    m = parse_air(data)[0xFF]
    assert m[:4] == b"\x4c\x00\x11\x36" and len(m) == 26, m.hex()
    device, sealed, tag = m[4:10], m[10:22], m[22:]
    n = nonce(struct.pack("<Q", state))
    # Only 4 bytes of the tag are sent, so this gets the text from the key stream and seals it again
    stream = ChaCha20Poly1305(key).encrypt(n, bytes(12), None)[:12]
    text = bytes(a ^ b for a, b in zip(sealed, stream))
    assert ChaCha20Poly1305(key).encrypt(n, text, device)[:16] == sealed + tag
    number, iid = struct.unpack("<HH", text[:4])
    assert number == state
    return device, iid, text[4:]
