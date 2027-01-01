"""A HomeKit controller for the tests, written from the protocol and apart from the C code. Needs cryptography.

It only ever talks to the test program on 127.0.0.1. All crypto comes from OpenSSL and Python's integers.
"""

import hashlib
import hmac
import json
import os
import socket
import struct

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

METHOD, IDENTIFIER, SALT, PUBLIC_KEY, PROOF, SEALED, STATE, ERROR = range(8)
SIGNATURE, PERMISSIONS, SEPARATOR = 10, 11, 255
RAW = (serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def sha512(*parts):
    return hashlib.sha512(b"".join(parts)).digest()


def derive(secret, name, info=None):
    salt, info = (f"{name}-Salt", f"{name}-Info") if info is None else (name, info)
    return HKDF(hashes.SHA512(), 32, salt.encode(), info.encode()).derive(secret)


def nonce(name):
    return bytes(4) + name


def tlv(*items):
    out = b""
    for kind, value in items:
        value = bytes([value]) if isinstance(value, int) else value
        while True:
            out += bytes([kind, min(len(value), 255)]) + value[:255]
            value = value[255:]
            if not value:
                break
    return out


def parse_tlv(data):
    """List of (type, value), with split values joined."""
    out, last = [], None
    while data:
        kind, n = data[0], data[1]
        value, data = data[2 : 2 + n], data[2 + n :]
        assert len(value) == n
        if last == (kind, 255):
            out[-1] = (kind, out[-1][1] + value)
        else:
            out.append((kind, value))
        last = (kind, n)
    return out


class Refused(Exception):
    """The accessory has answered with an error of pairing."""


def reply_of(data, state):
    t = dict(parse_tlv(data))
    assert t[STATE] == bytes([state]), t
    if ERROR in t:
        raise Refused(t[ERROR][0])
    return t


# ---- SRP-6a, RFC 5054 with SHA-512 ---------------------------------------------------------------


def group_3072():
    """The prime of RFC 3526: 2^3072 - 2^3008 - 1 + 2^64 * (floor(2^2942 * pi) + 1690314)."""
    bits = 3000

    def arctan_inverse(x):
        total = term = (1 << bits) // x
        n, sign = 3, -1
        while term:
            term //= x * x
            total += sign * (term // n)
            n, sign = n + 2, -sign
        return total

    pi = 4 * (4 * arctan_inverse(5) - arctan_inverse(239))
    return 2**3072 - 2**3008 - 1 + 2**64 * ((pi >> (bits - 2942)) + 1690314)


N, G = group_3072(), 5


def number(data):
    return int.from_bytes(data, "big")


def pad(n):
    return n.to_bytes(384, "big")


def short(n):
    return n.to_bytes((n.bit_length() + 7) // 8, "big")


def srp(code, salt, B, a):
    """Returns A, M1, the M2 to expect, and K, from the secret a.

    Where zeros at the start of a number count is as in Apple's HomeKitADK."""
    user = b"Pair-Setup"
    a, B = number(a), number(B)
    A = pow(G, a, N)
    x = number(sha512(salt, sha512(user, b":", code.encode())))
    k, u = number(sha512(pad(N), pad(G))), number(sha512(pad(A), pad(B)))
    S = pow(B - k * pow(G, x, N), a + u * x, N)
    K = sha512(short(S))
    mix = bytes(p ^ q for p, q in zip(sha512(short(N)), sha512(short(G))))
    M1 = sha512(mix, sha512(user), salt, short(A), short(B), K)
    return short(A), M1, sha512(pad(A), M1, K), K


# ---- Connection ----------------------------------------------------------------------------------


class Connection:
    def __init__(self, port, host="127.0.0.1", connect=socket.create_connection):
        self.socket = connect((host, port), 20)
        self.keys = None
        self.plain = self.sealed = b""
        self.events = []

    def close(self):
        self.socket.close()

    # -- Bytes

    def seal(self, data, most=1024):
        out = b""
        for i in range(0, len(data), most):
            part = data[i : i + most]
            head = struct.pack("<H", len(part))
            n = bytes(4) + struct.pack("<Q", self.sent)
            out += head + ChaCha20Poly1305(self.keys[1]).encrypt(n, part, head)
            self.sent += 1
        return out

    def send(self, data, most=1024):
        self.socket.sendall(self.seal(data, most) if self.keys else data)

    def more(self):
        data = self.socket.recv(65536)
        if not data:
            raise EOFError
        if not self.keys:
            self.plain += data
            return
        self.sealed += data
        while len(self.sealed) >= 2:
            n = struct.unpack("<H", self.sealed[:2])[0]
            assert 0 < n <= 1024
            if len(self.sealed) < n + 18:
                break
            frame, self.sealed = self.sealed[: n + 18], self.sealed[n + 18 :]
            count = bytes(4) + struct.pack("<Q", self.received)
            self.plain += ChaCha20Poly1305(self.keys[0]).decrypt(count, frame[2:], frame[:2])
            self.received += 1

    def take(self, n):
        while len(self.plain) < n:
            self.more()
        data, self.plain = self.plain[:n], self.plain[n:]
        return data

    def line(self):
        while b"\r\n" not in self.plain:
            self.more()
        line, self.plain = self.plain.split(b"\r\n", 1)
        return line.decode()

    # -- HTTP

    def message(self):
        """Returns (protocol, status, headers, body) of a reply or an event."""
        protocol, status, _ = self.line().split(" ", 2)
        headers = {}
        while line := self.line():
            name, value = line.split(":", 1)
            headers[name.lower()] = value.strip()
        if headers.get("transfer-encoding") == "chunked":
            body = b""
            while n := int(self.line(), 16):
                body += self.take(n)
                assert self.take(2) == b"\r\n"
            assert self.line() == ""
        else:
            body = self.take(int(headers.get("content-length", 0)))
        return protocol, int(status), headers, body

    def reply(self):
        while True:
            protocol, status, headers, body = self.message()
            if protocol != "EVENT/1.0":
                assert protocol == "HTTP/1.1"
                return status, headers, body
            self.events.append(json.loads(body))

    def event(self):
        """The next one, as {iid: value}."""
        if not self.events:
            protocol, status, headers, body = self.message()
            assert (protocol, status) == ("EVENT/1.0", 200)
            assert headers["content-type"] == "application/hap+json"
            self.events.append(json.loads(body))
        return {c["iid"]: c["value"] for c in self.events.pop(0)["characteristics"]}

    def ask(self, method, path, body=b"", kind="application/hap+json", most=1024):
        head = f"{method} {path} HTTP/1.1\r\nHost: test\r\n"
        if body:
            head += f"Content-Type: {kind}\r\nContent-Length: {len(body)}\r\n"
        self.send(head.encode() + b"\r\n" + body, most)
        return self.reply()

    def json(self, method, path, value=None):
        body = json.dumps(value).encode() if value is not None else b""
        status, _, body = self.ask(method, path, body)
        return status, json.loads(body) if body else None

    def pairing(self, path, *items):
        kind = "application/pairing+tlv8"
        status, headers, body = self.ask("POST", path, tlv(*items), kind)
        assert (status, headers.get("content-type")) == (200, kind), (status, body)
        return body


# ---- Controller ----------------------------------------------------------------------------------


class Controller:
    def __init__(self, name=b"12345678-ABCD-4321-9876-0123456789AB"):
        self.name = name
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key().public_bytes(*RAW)
        self.accessory = self.accessory_key = None

    def setup_start(self, c, method=0):
        t = reply_of(c.pairing("/pair-setup", (METHOD, method), (STATE, 1)), 2)
        return t[SALT], t[PUBLIC_KEY]

    def setup_prove(self, c, code, salt, B, a=None):
        A, M1, M2, K = srp(code, salt, B, a or os.urandom(32))
        t = reply_of(c.pairing("/pair-setup", (STATE, 3), (PUBLIC_KEY, A), (PROOF, M1)), 4)
        assert hmac.compare_digest(t[PROOF], M2)
        return K

    def setup_exchange(self, c, K, spoil=False):
        key = derive(K, "Pair-Setup-Encrypt")
        proof = derive(K, "Pair-Setup-Controller-Sign") + self.name + self.public
        signature = self.key.sign(proof + b"x" * spoil)
        inner = tlv((IDENTIFIER, self.name), (PUBLIC_KEY, self.public), (SIGNATURE, signature))
        sealed = ChaCha20Poly1305(key).encrypt(nonce(b"PS-Msg05"), inner, None)
        t = reply_of(c.pairing("/pair-setup", (STATE, 5), (SEALED, sealed)), 6)
        plain = ChaCha20Poly1305(key).decrypt(nonce(b"PS-Msg06"), t[SEALED], None)
        t = dict(parse_tlv(plain))
        name, public = t[IDENTIFIER], t[PUBLIC_KEY]
        Ed25519PublicKey.from_public_bytes(public).verify(
            t[SIGNATURE], derive(K, "Pair-Setup-Accessory-Sign") + name + public
        )
        self.accessory, self.accessory_key = name, public

    def pair(self, c, code):
        salt, B = self.setup_start(c)
        self.setup_exchange(c, self.setup_prove(c, code, salt, B))

    def verify(self, c, spoil=False):
        mine = X25519PrivateKey.generate()
        ours = mine.public_key().public_bytes(*RAW)
        t = reply_of(c.pairing("/pair-verify", (STATE, 1), (PUBLIC_KEY, ours)), 2)
        theirs = t[PUBLIC_KEY]
        shared = mine.exchange(X25519PublicKey.from_public_bytes(theirs))
        key = derive(shared, "Pair-Verify-Encrypt")
        plain = ChaCha20Poly1305(key).decrypt(nonce(b"PV-Msg02"), t[SEALED], None)
        t = dict(parse_tlv(plain))
        assert t[IDENTIFIER] == self.accessory
        Ed25519PublicKey.from_public_bytes(self.accessory_key).verify(
            t[SIGNATURE], theirs + self.accessory + ours
        )
        signature = self.key.sign(ours + self.name + theirs + b"x" * spoil)
        inner = tlv((IDENTIFIER, self.name), (SIGNATURE, signature))
        sealed = ChaCha20Poly1305(key).encrypt(nonce(b"PV-Msg03"), inner, None)
        reply_of(c.pairing("/pair-verify", (STATE, 3), (SEALED, sealed)), 4)
        names = "Control-Read-Encryption-Key", "Control-Write-Encryption-Key"
        c.keys = [derive(shared, "Control-Salt", n) for n in names]
        c.sent = c.received = 0
        c.shared = shared


def add_pairing(c, other, permissions=0):
    items = (STATE, 1), (METHOD, 3), (IDENTIFIER, other.name), (PUBLIC_KEY, other.public)
    reply_of(c.pairing("/pairings", *items, (PERMISSIONS, permissions)), 2)


def remove_pairing(c, name):
    reply_of(c.pairing("/pairings", (STATE, 1), (METHOD, 4), (IDENTIFIER, name)), 2)


def list_pairings(c):
    """{name: (public key, permissions)}"""
    items = parse_tlv(c.pairing("/pairings", (STATE, 1), (METHOD, 5)))
    assert items[0] == (STATE, b"\2")
    if items[1][0] == ERROR:
        raise Refused(items[1][1][0])
    out, entry = {}, {}
    for kind, value in [*items[1:], (SEPARATOR, b"")]:
        if kind == SEPARATOR:
            out[entry[IDENTIFIER]] = entry[PUBLIC_KEY], entry[PERMISSIONS][0]
            entry = {}
        else:
            entry[kind] = value
    return out
