"""A server of TLS 1.3 that gives messages without records, also such as no real server would send. For hs_native.py"""

import hashlib
import hmac
import os
import struct

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, x25519

X25519, P256 = 0x1D, 0x17
RETRY = hashlib.sha256(b"HelloRetryRequest").digest()


def number(v, n):
    return v.to_bytes(n, "big")


def vector(data, n):  # its length comes first
    return number(len(data), n) + data


def message(kind, body):
    return number(kind, 1) + vector(body, 3)


def extensions(items):
    return vector(b"".join(number(kind, 2) + vector(body, 2) for kind, body in items), 2)


class Hello:
    """A ClientHello in its parts"""

    def __init__(h, data, datagrams=False):
        assert data[0] == 1 and int.from_bytes(data[1:4], "big") == len(data) - 4
        h.version, h.random = data[4:6], data[6:38]
        at = 39 + data[38]
        h.session = data[39:at]
        if datagrams:  # the place of the cookie of DTLS 1.2
            assert data[at] == 0
            at += 1
        n = int.from_bytes(data[at:at + 2], "big")
        h.suites = struct.unpack(">%dH" % (n // 2), data[at + 2:at + 2 + n])
        at += 2 + n
        assert data[at:at + 2] == b"\1\0"
        assert int.from_bytes(data[at + 2:at + 4], "big") == len(data) - at - 4
        at, h.extensions = at + 4, {}
        while at < len(data):
            kind, n = struct.unpack(">HH", data[at:at + 4])
            assert kind not in h.extensions
            h.extensions[kind] = data[at + 4:at + 4 + n]
            at += 4 + n
        assert at == len(data)
        share = h.extensions[51]
        h.group, n = struct.unpack(">HH", share[2:6])
        h.public = share[6:]
        assert len(h.public) == n == len(share) - 6


class Server:
    def __init__(s, hello, key, chain, suite=0x1301, psk=None, datagrams=False):
        """key: a private key. chain: certificates in DER. psk: to go on with an old session, see resumption(). datagrams: DTLS"""
        s.datagrams, s.old, s.new = datagrams, 0xFEFD if datagrams else 0x0303, 0xFEFC if datagrams else 0x0304
        s.hello, s.key, s.chain, s.suite = Hello(hello, datagrams), key, chain, suite
        s.hash = hashlib.sha384 if suite == 0x1302 else hashlib.sha256
        s.size = s.hash().digest_size
        s.psk = psk
        s.sent = hello  # all messages so far

    def add(s, data):
        s.sent += data
        return data

    # ---- Secrets

    def expand(s, secret, label, context, n=None):
        n = s.size if n is None else n
        info = number(n, 2) + vector((b"dtls13" if s.datagrams else b"tls13 ") + label, 1) + vector(context, 1) + b"\1"
        return hmac.digest(secret, info, s.hash)[:n]

    def derive(s, secret, label, messages=None):
        return s.expand(secret, label, s.hash(s.sent if messages is None else messages).digest())

    def extract(s, salt, secret):
        return hmac.digest(salt, secret, s.hash)

    def binder_good(s):  # of the last ClientHello
        early = s.extract(bytes(s.size), s.psk)
        key = s.expand(s.derive(early, b"res binder", b""), b"finished", b"")
        n = s.size + 3
        return s.sent[-n:] == vector(vector(hmac.digest(key, s.hash(s.sent[:-n]).digest(), s.hash), 1), 2)

    def resumption(s, nonce):  # the next psk. After all messages
        return s.expand(s.derive(s.master, b"res master"), b"resumption", nonce)

    def shared(s):
        if s.hello.group == X25519:
            own = x25519.X25519PrivateKey.generate()
            s.public = own.public_key().public_bytes_raw()
            return own.exchange(x25519.X25519PublicKey.from_public_bytes(s.hello.public))
        own = ec.generate_private_key(ec.SECP256R1())
        s.public = own.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        return own.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), s.hello.public))

    # ---- Messages. Each one is part of the transcript

    def server_hello(s, version=None, random=None, session=None, suite=None, compression=0, items=None, more=(), group=None,
                     public=None):
        shared = s.shared()
        if items is None:
            items = [(43, number(s.new, 2)), (51, number(group or s.hello.group, 2) + vector(s.public if public is None else public, 2))]
        m = s.add(message(2, number(version or s.old, 2) + (random or os.urandom(32)) + vector(s.hello.session if session is None else session, 1) +
                          number(suite or s.suite, 2) + number(compression, 1) + extensions([*items, *more])))
        early = s.extract(bytes(s.size), s.psk or bytes(s.size))
        handshake = s.extract(s.derive(early, b"derived", b""), shared)
        s.client, s.server = s.derive(handshake, b"c hs traffic"), s.derive(handshake, b"s hs traffic")
        s.master = s.extract(s.derive(handshake, b"derived", b""), bytes(s.size))
        return m

    def retry(s, items, random=RETRY, **more):
        s.sent = message(254, s.hash(s.sent).digest())
        return s.add(message(2, number(s.old, 2) + random + vector(s.hello.session, 1) + number(more.get("suite", s.suite), 2) + b"\0" +
                             extensions(items)))

    def again(s, hello):  # the second ClientHello
        s.hello = Hello(s.add(hello), s.datagrams)

    def encrypted_extensions(s, items=()):
        return s.add(message(8, extensions(items)))

    def request(s, context=b"", items=((13, vector(bytes.fromhex("0403"), 2)),)):
        return s.add(message(13, vector(context, 1) + extensions(items)))

    def certificate(s, context=b"", items=(), chain=None):
        chain = s.chain if chain is None else chain
        return s.add(message(11, vector(context, 1) + vector(b"".join(vector(c, 3) + extensions(items) for c in chain), 3)))

    def verify(s, scheme=None, pad="pss", salt=None, context=b"TLS 1.3, server CertificateVerify", key=None):
        key = key or s.key
        rsa = not isinstance(key, ec.EllipticCurvePrivateKey)
        curve = None if rsa else key.curve.name
        scheme = scheme or (0x0804 if rsa else 0x0403 if curve == "secp256r1" else 0x0503)
        kind = {4: hashes.SHA256, 5: hashes.SHA384, 6: hashes.SHA512}[scheme & 15 if scheme >> 8 == 8 else scheme >> 8]()
        data = b" " * 64 + context + b"\0" + s.hash(s.sent).digest()
        if rsa:
            salt = kind.digest_size if salt is None else salt
            how = padding.PSS(padding.MGF1(kind), salt) if pad == "pss" else padding.PKCS1v15()
            signature = key.sign(data, how, kind)
        else:
            signature = key.sign(data, ec.ECDSA(kind))
        return s.add(message(15, number(scheme, 2) + vector(signature, 2)))

    def mac(s, secret):
        return hmac.digest(s.expand(secret, b"finished", b""), s.hash(s.sent).digest(), s.hash)

    def finished(s, mac=None):
        m = s.add(message(20, mac or s.mac(s.server)))
        s.client_application, s.server_application = s.derive(s.master, b"c ap traffic"), s.derive(s.master, b"s ap traffic")
        return m

    def update(s, secret):
        return s.expand(secret, b"traffic upd", b"")
