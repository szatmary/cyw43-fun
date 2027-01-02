"""The server of firmware/tls/hs as a process on this PC, a listening socket with records for it, and a client that can
break the rules. For hs_serve_native.py"""

import hashlib
import hmac
import os
from pathlib import Path
import socket
import struct
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519

from hs_client import ALERT, MESSAGES, PLAIN, Connection, Ended, Keys, Program
from hs_server import P256, RETRY, X25519, Server, extensions, message, number, vector

AES128, AES256, CHACHA = 0x1301, 0x1302, 0x1303
ECDSA_P256 = 0x0403
P384 = 0x18


def identity(files):
    """Of the files of a chain and its key in PEM: the secret number, and the certificates in DER"""
    chain, key = files
    secret = serialization.load_pem_private_key(Path(key).read_bytes(), None).private_numbers().private_value
    return secret.to_bytes(32, "big"), [c.public_bytes(serialization.Encoding.DER) for c in x509.load_pem_x509_certificates(Path(chain).read_bytes())]


class State:
    def __init__(s, alert, error, done, inside, data):
        s.alert, s.error, s.done, s.inside = alert, error, bool(done), bool(inside)
        s.suite, s.middlebox, s.resumed, s.fits = struct.unpack("4I", data)

    def __repr__(s):
        return "alert %d, error %d, done %d" % (s.alert, s.error, s.done)


class ServeProgram(Program):
    State = State

    def identity(p, secret, chain):
        """False = this chain cannot be shown"""
        return bool(p.do(1, secret + b"".join(vector(c, 2) for c in chain)).fits)

    def start(p, seed=None, now=None):
        return p.do(2, seed or os.urandom(32), int(now or time.time()))


class Served(Connection):
    """One client that has connected: its records, and the handshake in the program"""

    def __init__(c, program, s, cut=1 << 20, **start):
        c.p, c.cut, c.ours, c.theirs, c.text, c.ended = program, cut, None, None, b"", False
        c.flights, c.longest, c.seen, c.s = 1, 0, [], s
        s.settimeout(10)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        c.input = s.makefile("rb")
        c.p.start(**start)

    def carry(c, state):
        for what, level, *rest in c.p.order:
            if what == "message":
                c.record(MESSAGES, rest[0])
                if level == PLAIN and state.middlebox and c.flights == 1:
                    c.s.sendall(bytes.fromhex("140303000101"))
                c.flights += 1
            elif rest[0]:
                c.ours = Keys(*rest[1:])
            else:
                c.theirs = Keys(*rest[1:])
        if state.alert:
            c.record(ALERT, bytes([2, state.alert]))
        return state

    def line(c):
        """None = the client has closed"""
        while b"\n" not in c.text:
            if c.ended:
                return None
            try:
                c.read()
            except Ended:
                return None
        line, _, c.text = c.text.partition(b"\n")
        return line



class Listener:
    """Takes one client after the other, as a board does with its one handshake at a time. To a request of HTTP it answers
    with a page, and any other line comes back reversed, as from `openssl s_server -rev`"""

    PAGE = b"a page of the board\n" * 50

    def __init__(l, program, **start):
        l.p, l.start, l.results, l.seen = program, start, [], []
        l.socket = socket.create_server(("127.0.0.1", 0))
        l.port = l.socket.getsockname()[1]
        l.thread = threading.Thread(target=l.run, daemon=True)
        l.thread.start()

    def close(l):
        """Returns what became of each client: its state when it was over, or an error as text"""
        l.socket.close()  # ends accept()
        l.thread.join(20)
        return l.results

    def run(l):
        while True:
            try:
                s, _ = l.socket.accept()
            except OSError:
                return
            c = Served(l.p, s, **l.start)
            l.seen = c.seen  # the messages of the last client
            try:
                state = c.shake()
                l.results.append(state)
                while state.done:
                    line = c.line()
                    if line is None:
                        break
                    if line.startswith(b"GET "):
                        while c.line() not in (b"\r", b"", None):
                            pass
                        c.send(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(l.PAGE) + l.PAGE)
                        c.record(ALERT, b"\1\0")
                        break
                    c.send(line[::-1] + b"\n")
            except Ended as e:
                l.results.append("alert %s from the client" % e.args[0])
            except OSError as e:
                l.results.append(type(e).__name__)
            finally:
                c.close()


class Client(Server):
    """Messages of a client without records, also such as no real client would send, and the check of all that the server
    answers. `sent` are all messages so far"""

    def __init__(c, root=None, check=True):
        """root: the certificate that must have signed the server's, or be it. None = any. check: the certificates and the
        signature are real ones"""
        c.root, c.check, c.sent, c.psk, c.suite, c.hash, c.retried = root, check, b"", None, None, None, False
        c.keys = {}

    def choose(c, suite):
        c.suite, c.hash = suite, hashlib.sha384 if suite == AES256 else hashlib.sha256
        c.size = c.hash().digest_size

    def share(c, group):
        if group == X25519:
            c.keys[group] = x25519.X25519PrivateKey.generate()
            return c.keys[group].public_key().public_bytes_raw()
        c.keys[group] = ec.generate_private_key(ec.SECP256R1() if group == P256 else ec.SECP384R1())
        return c.keys[group].public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)

    def hello(c, suites=(AES128, AES256, CHACHA), groups=(X25519, P256), shares=None, schemes=(ECDSA_P256, 0x0804), versions=(0x0304,),
              session=bytes(range(32)), name="board.test", ticket=None, modes=(1,), version=0x0303, compression=b"\0", more=(),
              after=(), mac=None, without=()):
        """ticket: of tickets(). more: extensions before the ticket, after: behind it. without: numbers of extensions to leave out"""
        items = [(0, vector(b"\0" + vector(name.encode(), 2), 2))] if name else []
        items += [(10, vector(b"".join(number(g, 2) for g in groups), 2)),
                  (13, vector(b"".join(number(s, 2) for s in schemes), 2)),
                  (43, vector(b"".join(number(v, 2) for v in versions), 1)),
                  (51, vector(b"".join(number(g, 2) + vector(c.share(g), 2) for g in (groups[:1] if shares is None else shares)), 2)),
                  (45, vector(bytes(modes), 1))]
        items = [i for i in items if i[0] not in without] + list(more)
        size = 0
        if ticket:
            c.psk, size = ticket["psk"], len(ticket["psk"])
            items.append((41, vector(vector(ticket["data"], 2) + number(ticket.get("age", 0), 4), 2) + vector(vector(bytes(size), 1), 2)))
        items += after
        m = message(1, number(version, 2) + os.urandom(32) + vector(session, 1) + vector(b"".join(number(s, 2) for s in suites), 2) +
                    vector(compression, 1) + extensions(items))
        if ticket and not after:
            c.hash, c.size = (hashlib.sha384, 48) if size == 48 else (hashlib.sha256, 32)
            early = c.extract(bytes(size), c.psk)
            key = c.expand(c.derive(early, b"res binder", b""), b"finished", b"")
            m = m[:-size] + (mac or hmac.digest(key, c.hash(c.sent + m[:-size - 3]).digest(), c.hash))
        c.session = session
        return c.add(m)

    @staticmethod
    def split(data):
        while data:
            n = 4 + int.from_bytes(data[1:4], "big")
            assert n <= len(data), "a message is cut"
            yield data[0], data[4:n], data[:n]
            data = data[n:]

    @staticmethod
    def items(data):  # of a list of extensions
        n, found = int.from_bytes(data[:2], "big"), {}
        assert n == len(data) - 2
        at = 2
        while at < len(data):
            kind, size = struct.unpack(">HH", data[at:at + 4])
            assert kind not in found
            found[kind] = data[at + 4:at + 4 + size]
            at += 4 + size
        assert at == len(data)
        return found

    def take(c, flight):
        """The messages of the server up to its Finished, all checked. Returns their kinds, "retry" for a HelloRetryRequest"""
        kinds = []
        for kind, body, whole in c.split(flight):
            kinds.append(kind)
            if kind == 2:
                assert body[:2] == b"\3\3" and body[34] == len(c.session) and body[35:35 + body[34]] == c.session
                at = 35 + body[34]
                suite, compression = struct.unpack(">HB", body[at:at + 3])
                assert not compression and (c.suite in (None, suite))
                found = c.items(body[at + 3:])
                assert found.pop(43) == b"\3\4"
                share = found.pop(51)
                group = int.from_bytes(share[:2], "big")
                if body[2:34] == RETRY:
                    assert not c.retried and len(share) == 2 and not found
                    c.choose(suite)
                    c.retried, c.group = True, group
                    c.sent = message(254, c.hash(c.sent).digest()) + whole
                    kinds[-1] = "retry"
                    continue
                c.resumed = found.pop(41, None) == b"\0\0"
                assert not found and int.from_bytes(share[2:4], "big") == len(share) - 4
                c.choose(suite)
                c.add(whole)
                own = c.keys[group]
                if group == X25519:
                    shared = own.exchange(x25519.X25519PublicKey.from_public_bytes(share[4:]))
                else:
                    shared = own.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(own.curve, share[4:]))
                early = c.extract(bytes(c.size), c.psk if c.resumed else bytes(c.size))
                handshake = c.extract(c.derive(early, b"derived", b""), shared)
                c.client, c.server = c.derive(handshake, b"c hs traffic"), c.derive(handshake, b"s hs traffic")
                c.master = c.extract(c.derive(handshake, b"derived", b""), bytes(c.size))
                continue
            if kind == 8:
                assert body == b"\0\0"
            elif kind == 11:
                assert not c.resumed and body[0] == 0 and int.from_bytes(body[1:4], "big") == len(body) - 4
                c.chain, at = [], 4
                while at < len(body):
                    n = int.from_bytes(body[at:at + 3], "big")
                    c.chain.append(x509.load_der_x509_certificate(body[at + 3:at + 3 + n]) if c.check else None)
                    assert body[at + 3 + n:at + 5 + n] == b"\0\0"
                    at += 5 + n
                assert at == len(body) and c.chain
                for child, parent in zip(c.chain, c.chain[1:] + ([c.root] if c.root else [])) if c.check else ():
                    child.verify_directly_issued_by(parent)
            elif kind == 15:
                assert body[:2] == b"\4\3" and int.from_bytes(body[2:4], "big") == len(body) - 4
                signed = b" " * 64 + b"TLS 1.3, server CertificateVerify\0" + c.hash(c.sent).digest()
                if c.check:
                    c.chain[0].public_key().verify(body[4:], signed, ec.ECDSA(hashes.SHA256()))
            elif kind == 20:
                assert hmac.compare_digest(body, c.mac(c.server))
                c.add(whole)
                c.client_application, c.server_application = c.derive(c.master, b"c ap traffic"), c.derive(c.master, b"s ap traffic")
                continue
            else:
                raise AssertionError("message %d" % kind)
            c.add(whole)
        return kinds

    def finished(c, mac=None):
        return c.add(message(20, mac or c.mac(c.client)))

    def tickets(c, data):
        """Of the messages after the handshake: what hello() needs to go on with this session"""
        found = []
        for kind, body, _ in c.split(data):
            assert kind == 4
            seconds, add, n = struct.unpack(">IIB", body[:9])
            nonce, at = body[9:9 + n], 9 + n
            size = int.from_bytes(body[at:at + 2], "big")
            assert body[at + 2 + size:] == b"\0\0" and 0 < seconds <= 7 * 24 * 3600
            found.append({"data": body[at + 2:at + 2 + size], "psk": c.resumption(nonce), "age": add})
        return found
