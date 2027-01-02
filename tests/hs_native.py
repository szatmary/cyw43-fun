"""Tests the handshake of TLS 1.3, firmware/tls/hs, on this PC without a board: python tests/hs_native.py
Against the examples of RFC 8448, OpenSSL and a server of its own that breaks the rules. Needs a C compiler, openssl with
TLS 1.3, BEARSSL_PATH, MICRO_ECC_PATH and the Python package cryptography."""

import contextlib
from pathlib import Path
import os
import random
import socket
import subprocess
import tempfile
import time
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from hs_client import (APPLICATION, DAMAGED, DATE, HANDSHAKE, NAME as WRONG_NAME, PLAIN, PROTOCOL, TRUST, Connection, Ended,
                       Program, build)
from hs_server import P256, X25519, Hello, Server, extensions, message, number, vector
from tls_server import NAME, Authority, key_hash, openssl

UNEXPECTED, BAD_CERTIFICATE, UNSUPPORTED_CERTIFICATE, EXPIRED, ILLEGAL, UNKNOWN_CA, DECODE, DECRYPT, VERSION, INTERNAL, MISSING, UNSUPPORTED = (
    10, 42, 43, 45, 47, 48, 50, 51, 70, 80, 109, 110)  # alerts
AES128, AES256, CHACHA = 0x1301, 0x1302, 0x1303
SEED = bytes(range(32))


def setUpModule():
    global folder, program, ca
    folder = tempfile.TemporaryDirectory()
    program = build(folder.name)
    ca = Authority(folder.name, "root", "P-256")


def tearDownModule():
    folder.cleanup()


def der(chain):  # of a file with PEM
    return [c.public_bytes(serialization.Encoding.DER) for c in x509.load_pem_x509_certificates(Path(chain).read_bytes())]


def load_key(path):
    return serialization.load_pem_private_key(Path(path).read_bytes(), None)


class Case(unittest.TestCase):
    def setUp(t):
        t.p = Program(program)
        name, key = ca.root().split()
        t.p.root(bytes.fromhex(name), bytes.fromhex(key))

    def tearDown(t):
        t.assertEqual(t.p.close(), 0)

    def ends(t, state, alert, error):
        t.assertEqual((state.alert, state.error, state.done), (alert, error, False))
        t.assertFalse([s for s in t.p.secrets if s[0] == APPLICATION])


class Examples(unittest.TestCase):
    """RFC 8448, sections 3, 5 (HelloRetryRequest, P-256) and 7 (for middleboxes). tls/rfc8448.txt has the numbers of that text"""

    def test_secrets(t):
        p = Program(program)
        examples = {}
        for line in (Path(__file__).parent / "tls/rfc8448.txt").read_text().splitlines()[1:]:
            section, name, data = line.split()
            examples.setdefault(section, {}).setdefault(name, []).append(bytes.fromhex(data))
        for section, e in examples.items():
            with t.subTest(section):
                hellos = [m for pair in zip(e["ClientHello"], e["ServerHello"]) for m in pair]
                flight = [e[k][0] for k in ("EncryptedExtensions", "Certificate", "CertificateVerify")]
                finished = e["server_Finished"][0] + e["client_Finished"][0]
                before = b"".join(hellos)
                got = p.schedule(AES128, e["shared"][0], before + b"".join(flight) + finished,
                                 len(hellos[0]) if len(hellos) > 2 else 0, len(before), len(before + b"".join(flight)))
                names = ["early", "handshake", "c_hs_traffic", "s_hs_traffic", "server_Finished", "client_Finished", "master",
                         "c_ap_traffic", "s_ap_traffic", "exp_master", "res_master"]
                for name, value in zip(names, got):
                    t.assertEqual(value[:32], e[name][0][-32:], name)
        t.assertEqual(p.close(), 0)


@contextlib.contextmanager
def s_server(files, *options):
    """OpenSSL's, which sends each line back to front. Gives its port and its process"""
    with socket.create_server(("127.0.0.1", 0)) as s:
        port = s.getsockname()[1]
    end = "-----END CERTIFICATE-----\n"
    others = Path(files[0]).read_text().partition(end)[2]
    if others:  # not the server's own, or it sends that twice
        rest = Path(files[0]).with_suffix(".rest")
        rest.write_text(others)
        options += "-cert_chain", rest
    p = subprocess.Popen(["openssl", "s_server", "-accept", "127.0.0.1:%d" % port, "-cert", files[0], "-key", files[1], "-rev", "-quiet",
                          *options], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(200):
            with contextlib.suppress(ConnectionRefusedError):
                socket.create_connection(("127.0.0.1", port)).close()
                break
            time.sleep(0.02)
        yield port
    finally:
        p.kill()
        p.wait()


class OpenSSL(Case):
    def talk(t, port, cut=1 << 20, **start):
        c = Connection(t.p, port, NAME, cut=cut, **start)
        try:
            state = c.shake()
            t.assertEqual((state.alert, state.done), (0, True), state)
            for text in b"a line of text", os.urandom(6000).hex().encode():
                c.send(text + b"\n")
                t.assertEqual(c.receive(len(text) + 1), text[::-1] + b"\n")
            return c
        finally:
            c.close()

    def test_keys_and_suites(t):
        for kind in "P-256", "P-384", "rsa2048", "rsa3072", "rsa4096":
            with s_server(ca.server(kind)) as port:
                t.talk(port)
        rsa = ca.server("rsa2048")
        for suite, number in ("TLS_AES_128_GCM_SHA256", AES128), ("TLS_AES_256_GCM_SHA384", AES256), ("TLS_CHACHA20_POLY1305_SHA256", CHACHA):
            for groups in "X25519", "P-256":
                for schemes in "rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384", "rsa_pss_rsae_sha512":
                    with t.subTest(suite=suite, groups=groups, schemes=schemes):
                        with s_server(rsa, "-ciphersuites", suite, "-groups", groups, "-sigalgs", schemes) as port:
                            c = t.talk(port)
                            t.assertEqual(t.p.state.suite, number)
                            t.assertEqual(sum(m[0] == 2 for level, m in c.seen), 1 + (groups == "P-256"))

    def test_variants(t):
        for intermediate in "P-384", "rsa4096", "P-256":
            with s_server(ca.server("rsa2048", intermediate=intermediate)) as port:
                t.talk(port)
        files = ca.server(intermediate="rsa2048")
        for options in ([], ["-record_padding", "512"], ["-max_send_frag", "512"], ["-stateless"], ["-groups", "P-256", "-stateless"],
                        ["-verify", "3"], ["-num_tickets", "5"], ["-no_middlebox"]):
            for start in {}, {"cut": 1}, {"cut": 7, "session_id": False}:
                with t.subTest(options=options, **start), s_server(files, *options) as port:
                    t.talk(port, **start)

    def test_sessions(t):
        for options in [], ["-groups", "P-256"], ["-ciphersuites", "TLS_AES_256_GCM_SHA384"], ["-num_tickets", "1"], ["-stateless"]:
            with t.subTest(options), s_server(ca.server(), *options) as port:
                for n in range(4):
                    t.talk(port)
                    t.assertEqual(t.p.state.resumed, n > 0)
        with s_server(ca.server(), "-num_tickets", "0") as port:
            for _ in range(2):
                t.talk(port)
                t.assertFalse(t.p.state.resumed)

    def test_nothing_in_common(t):
        for options in ["-tls1_2"], ["-groups", "P-384"], ["-sigalgs", "ecdsa_secp521r1_sha512"]:
            with t.subTest(options), s_server(ca.server(), *options) as port:
                c = Connection(t.p, port, NAME)
                t.assertRaises(Ended, c.shake)
                t.assertFalse(t.p.state.done)
                c.close()


class Certificates(Case):
    """The bad ones of tls.py. The signature of the handshake is right, so only the check can refuse them"""

    def shake(t, files, name=NAME, now=None, chain=None):
        s = Server(t.p.start(name, now=now), load_key(files[1]), der(files[0]) if chain is None else chain)
        t.p.take(PLAIN, s.server_hello())
        return t.p.take(HANDSHAKE, s.encrypted_extensions() + s.certificate() + s.verify() + s.finished())

    def refused(t, alert, error, *a, **k):
        t.ends(t.shake(*a, **k), alert, error)

    def test_good(t):
        t.assertTrue(t.shake(ca.server()).done)
        t.assertTrue(t.shake(ca.server(name="*.test")).done)

    def test_wrong(t):
        files = ca.server()
        t.refused(BAD_CERTIFICATE, WRONG_NAME, files, "other.test")
        t.refused(BAD_CERTIFICATE, WRONG_NAME, files, "127.0.0.1")
        t.refused(BAD_CERTIFICATE, WRONG_NAME, files, "a." + NAME)
        t.refused(EXPIRED, DATE, ca.server(end="20251231000000Z"))
        t.refused(EXPIRED, DATE, ca.server(start="20390101000000Z"))
        t.refused(EXPIRED, DATE, files, now=time.time() + 20 * 365 * 86400)
        t.refused(UNKNOWN_CA, TRUST, Authority(folder.name, "b", "P-256").server())
        t.refused(BAD_CERTIFICATE, DAMAGED, ca.server("rsa1024"))

    def test_forged_roots(t):
        fake = Authority(folder.name, "fake", "P-256")
        openssl("req", "-x509", "-new", "-key", fake.key, "-out", fake.pem, "-days", 3650, "-subj", "/CN=Test root root",
                "-addext", "basicConstraints=critical,CA:TRUE")
        t.refused(UNKNOWN_CA, TRUST, fake.server())
        own = Path(folder.name) / "own"
        Authority.make_key(own.with_suffix(".key"), "P-256")
        openssl("req", "-x509", "-new", "-key", own.with_suffix(".key"), "-out", own.with_suffix(".pem"), "-not_before",
                "20250101000000Z", "-not_after", "20400101000000Z", "-subj", "/CN=" + NAME, "-addext", "subjectAltName=DNS:" + NAME)
        t.refused(UNKNOWN_CA, TRUST, (own.with_suffix(".pem"), own.with_suffix(".key")))

    def test_usage(t):
        """A key that may not sign"""
        files = ca.server()
        good, issuer = (x509.load_pem_x509_certificate(Path(f).read_bytes()) for f in (files[0], ca.pem))
        for sign in True, False:
            usage = x509.KeyUsage(sign, False, False, False, not sign, False, False, False, False)
            c = x509.CertificateBuilder(issuer.subject, good.subject, good.public_key(), 1, good.not_valid_before_utc, good.not_valid_after_utc)
            c = c.add_extension(x509.SubjectAlternativeName([x509.DNSName(NAME)]), False).add_extension(usage, True)
            c = c.sign(load_key(ca.key), hashes.SHA256()).public_bytes(serialization.Encoding.DER)
            if sign:
                t.assertTrue(t.shake(files, chain=[c]).done)
            else:
                t.refused(UNSUPPORTED_CERTIFICATE, DAMAGED, files, chain=[c])

    def test_chain(t):
        files = ca.server(intermediate="P-256")
        server, middle = der(files[0])
        t.assertTrue(t.shake(files).done)
        t.refused(UNKNOWN_CA, TRUST, files, chain=[server])
        t.assertEqual(t.shake(files, chain=[middle, server]).error, WRONG_NAME)
        # A certificate of a server is no authority
        leaf = ca.server()
        t.assertNotEqual(t.shake(files, chain=[server, *der(leaf[0])]).alert, 0)

    def test_every_byte(t):
        files = ca.server(intermediate="P-256")
        chain, rng = der(files[0]), random.Random(1)
        for which, certificate in enumerate(chain):
            for at in range(len(certificate)):
                bad = bytearray(certificate)
                bad[at] ^= 1 << rng.randrange(8)
                state = t.shake(files, chain=[bytes(bad) if i == which else c for i, c in enumerate(chain)])
                t.assertNotEqual(state.alert, 0, (which, at))
                t.assertFalse(state.done)


class Rules(Case):
    """A server that breaks them, with a transcript that is right all the same"""

    @classmethod
    def setUpClass(c):
        c.files = ca.server()
        c.key, c.chain = load_key(c.files[1]), der(c.files[0])
        rsa = ca.server("rsa2048")
        c.rsa = load_key(rsa[1]), der(rsa[0])

    def server(t, suite=AES128, rsa=False, **start):
        return Server(t.p.start(NAME, **start), *(t.rsa if rsa else (t.key, t.chain)), suite)

    def hello(t, alert, error=PROTOCOL, **how):
        with t.subTest(how):
            t.ends(t.p.take(PLAIN, t.server().server_hello(**how)), alert, error)

    def test_client_hello(t):
        for record_max in 0, 1439:
            h = t.server(record_max=record_max).hello
            t.assertEqual((h.version, h.suites, h.group, len(h.session)), (b"\3\3", (CHACHA, AES128, AES256), X25519, 32))
            t.assertEqual(set(h.extensions), {0, 10, 13, 43, 45, 50, 51} | ({28} if record_max else set()))
            t.assertEqual(h.extensions[43], b"\2\3\4")
            t.assertEqual(h.extensions[0], vector(b"\0" + vector(NAME.encode(), 2), 2))
        t.assertEqual(t.server(session_id=False).hello.session, b"")
        a, b = t.server().hello, t.server().hello
        t.assertFalse({a.random, a.session, a.public} & {b.random, b.session, b.public})

    def test_server_hello(t):
        share = lambda s: (51, number(X25519, 2) + vector(s, 2))
        version = (43, b"\3\4")
        t.hello(ILLEGAL, version=0x0304)
        t.hello(ILLEGAL, version=0x0302)
        t.hello(ILLEGAL, session=b"")
        t.hello(ILLEGAL, session=bytes(32))
        s = t.server()
        t.ends(t.p.take(PLAIN, s.server_hello(session=s.hello.session + b"x")), ILLEGAL, PROTOCOL)
        t.hello(ILLEGAL, compression=1)
        for suite in 0x1304, 0xC02B, 0:
            t.hello(ILLEGAL, suite=suite or 0xFFFF)
        t.hello(ILLEGAL, group=P256)
        t.hello(ILLEGAL, public=bytes(32))  # the secret would be 0
        t.hello(ILLEGAL, public=b"\1" + bytes(31))
        t.hello(ILLEGAL, public=b"\1" * 31)
        t.hello(ILLEGAL, public=b"")
        t.hello(MISSING, items=[version])
        t.hello(ILLEGAL, items=[(43, b"\3\3"), share(b"\1" * 32)])
        t.hello(ILLEGAL, items=[(43, b"\x7f\x1c"), share(b"\1" * 32)])
        t.hello(DECODE, items=[(43, b"\3\4\0"), share(b"\1" * 32)])
        t.hello(DECODE, items=[version, (51, share(b"\1" * 32)[1] + b"\0")])
        t.hello(ILLEGAL, more=[version])      # twice
        t.hello(ILLEGAL, more=[(10, b"\0\2\0\x1d")])  # not in this message
        t.hello(UNSUPPORTED, more=[(41, b"\0\0")])  # we have offered no PSK
        t.hello(ILLEGAL, more=[(45, b"\1\1")])
        t.hello(UNSUPPORTED, more=[(0xFF01, b"\0")])
        t.hello(UNSUPPORTED, more=[(0x1234, b"")])

    def test_downgrade(t):
        for items in [], [(0xFF01, b"\0")]:
            t.hello(VERSION, items=items)
            t.hello(ILLEGAL, items=items, random=bytes(24) + b"DOWNGRD\1")
            t.hello(ILLEGAL, items=items, random=bytes(24) + b"DOWNGRD\0")
        # TLS 1.0 and 1.2 without any extensions
        for version in b"\3\1", b"\3\3":
            t.server()
            t.ends(t.p.take(PLAIN, message(2, version + bytes(32) + b"\0\xc0\x2f\0")), VERSION, PROTOCOL)

    def retried(t, items, suite=AES128):
        s = t.server(suite)
        return s, t.p.take(PLAIN, s.retry(items))

    def test_retry(t):
        version, group, cookie = (43, b"\3\4"), (51, number(P256, 2)), (44, vector(b"c" * 300, 2))
        for suite in AES128, AES256, CHACHA:
            for items in [version, group], [version, cookie], [version, group, cookie]:
                s, state = t.retried(items, suite)
                t.assertEqual(state.alert, 0)
                first = s.hello
                s.again(t.p.messages[0][1])
                t.assertEqual((s.hello.random, s.hello.session, s.hello.suites), (first.random, first.session, first.suites))
                t.assertEqual(s.hello.group, P256 if group in items else X25519)
                t.assertEqual(s.hello.extensions.get(44), cookie[1] if cookie in items else None)
                t.p.take(PLAIN, s.server_hello())
                t.assertTrue(t.p.take(HANDSHAKE, s.encrypted_extensions() + s.certificate() + s.verify() + s.finished()).done)
        for items, alert in (([version], ILLEGAL), ([group], VERSION), ([version, (51, number(X25519, 2))], ILLEGAL),
                             ([version, (51, number(0x18, 2))], ILLEGAL), ([version, (51, b"\0\x17\0")], DECODE),
                             ([version, (44, b"\0\0")], DECODE), ([version, (44, b"")], DECODE), ([version, group, (0, b"")], ILLEGAL),
                             ([version, group, group], ILLEGAL), ([version, group, (99, b"")], UNSUPPORTED),
                             ([version, (44, vector(b"c" * 1000, 2))], INTERNAL)):
            with t.subTest(items):
                t.ends(t.retried(items)[1], alert, PROTOCOL)
                t.assertEqual(t.p.messages, [])
        s, _ = t.retried([version, group])
        t.ends(t.p.take(PLAIN, s.retry([version, (44, vector(b"c", 2))])), UNEXPECTED, PROTOCOL)  # a second one
        s, _ = t.retried([version, group])
        s.again(t.p.messages[0][1])
        t.ends(t.p.take(PLAIN, s.server_hello(suite=AES256)), ILLEGAL, PROTOCOL)  # it has chosen another one before
        for public in b"\4" + bytes(64), b"\4" + b"\1" * 64, b"\2" + b"\1" * 32, b"\1" * 65:  # no points of the curve
            s, _ = t.retried([version, group])
            s.again(t.p.messages[0][1])
            t.ends(t.p.take(PLAIN, s.server_hello(public=public)), ILLEGAL, PROTOCOL)

    def after_hello(t, steps, alert, error=PROTOCOL, rsa=False, **start):
        s = t.server(rsa=rsa, **start)
        t.p.take(PLAIN, s.server_hello())
        t.ends(t.p.take(HANDSHAKE, steps(s)), alert, error)

    def test_extensions(t):
        for items, alert in (([(0, b"\0")], DECODE), ([(43, b"\3\4")], ILLEGAL), ([(51, b"")], ILLEGAL), ([(16, b"\0\3\2h2")], UNSUPPORTED),
                             ([(0, b""), (0, b"")], ILLEGAL), ([(28, b"\4\0")], UNSUPPORTED), ([(1, b"\1")], UNSUPPORTED), ([(42, b"")], UNSUPPORTED)):
            with t.subTest(items):
                t.after_hello(lambda s: s.encrypted_extensions(items), alert)
        for body, alert in (b"\0\x3f", ILLEGAL), (b"\4", DECODE), (b"\4\0\0", DECODE):
            t.after_hello(lambda s: s.encrypted_extensions([(28, body)]), alert, record_max=1439)
        s = t.server(record_max=1439)
        t.p.take(PLAIN, s.server_hello())
        state = t.p.take(HANDSHAKE, s.encrypted_extensions([(0, b""), (10, b"\0\2\0\x1d"), (28, b"\4\0")]))
        t.assertEqual((state.alert, state.record_max), (0, 1024))

    def test_request(t):
        for context, items, alert in ((b"x", ((13, b"\0\2\4\3"),), ILLEGAL), (b"", (), MISSING), (b"", ((13, b""), (13, b"")), ILLEGAL)):
            t.after_hello(lambda s: s.encrypted_extensions() + s.request(context, items), alert)
        for body, alert in ((b"", DECODE), (b"\0", DECODE), (b"\0\0", DECODE), (b"\0\0\1", DECODE), (b"\0\0\1\0", DECODE),
                            (b"\0\0\4\0\x0d\0\1", DECODE), (b"\0\0\5\0\x0d\0\0\0", DECODE), (b"\0\0\4\0\x0d\0\0\0", DECODE)):
            t.after_hello(lambda s: s.encrypted_extensions() + message(13, body), alert)
        # A long list of authorities, which does not fit into our memory
        for cut in 1, 7, 1400:
            for more in (47, b"xyz"), (47, bytes(60000)):
                s = t.server()
                t.p.take(PLAIN, s.server_hello())
                flight = s.encrypted_extensions() + s.request(items=(more, (13, b"\0\2\4\3"), (0x1234, b""))) + s.certificate() + s.verify()
                t.assertTrue(t.p.take(HANDSHAKE, flight + s.finished(), cut).done)
                sent = t.p.messages
                t.assertEqual(sent[0], (HANDSHAKE, message(11, bytes(4))))
                s.add(sent[0][1])
                t.assertEqual(sent[1], (HANDSHAKE, message(20, s.mac(s.client))))

    def test_certificate(t):
        before = lambda s: s.encrypted_extensions()
        t.after_hello(lambda s: before(s) + s.certificate(context=b"x"), ILLEGAL)
        t.after_hello(lambda s: before(s) + s.certificate(items=[(5, b"")]), UNSUPPORTED)
        t.after_hello(lambda s: before(s) + s.certificate(chain=[]), DECODE)
        t.after_hello(lambda s: before(s) + s.certificate(chain=[b""]), DECODE)
        for body in b"", b"\0", b"\0\0\0\1\0", b"\0\0\0\5\0\0\1x", b"\0\0\0\4\0\0\0\0", b"\0\0\0\6\0\0\2x\0\0", b"\0\0\0\3\0\0\1", b"\0\0\0\7\0\0\1x\0\0":
            t.after_hello(lambda s: before(s) + message(11, body), DECODE)

    def test_verify(t):
        def steps(**how):
            return lambda s: s.encrypted_extensions() + s.certificate() + s.verify(**how)

        t.after_hello(steps(context=b"TLS 1.3, client CertificateVerify"), DECRYPT, DAMAGED)
        t.after_hello(steps(key=load_key(ca.server()[1])), DECRYPT, DAMAGED)
        t.after_hello(steps(scheme=0x0503), ILLEGAL)  # P-256 with SHA-384
        t.after_hello(steps(scheme=0x0804, key=t.rsa[0]), ILLEGAL)  # the certificate has another kind of key
        for scheme in 0x0401, 0x0501, 0x0601:  # PKCS #1 is only for certificates
            t.after_hello(steps(scheme=scheme, pad="pkcs"), ILLEGAL, rsa=True)
        t.after_hello(steps(scheme=0x0804, pad="pkcs"), DECRYPT, DAMAGED, rsa=True)
        for salt in 0, 20, 33:
            t.after_hello(steps(salt=salt), DECRYPT, DAMAGED, rsa=True)
        before = lambda s: s.encrypted_extensions() + s.certificate()
        for body in b"", b"\4\3", b"\4\3\0\2x", b"\4\3\0\1xy":
            t.after_hello(lambda s: before(s) + message(15, body), DECODE)
        t.after_hello(lambda s: before(s) + message(15, b"\4\3\0\0"), DECRYPT, DAMAGED)
        t.after_hello(lambda s: before(s) + message(15, b"\4\3" + vector(b"0" * 900, 2)), DECRYPT, DAMAGED)
        t.after_hello(lambda s: before(s) + message(15, b"\4\3" + vector(b"0" * 2000, 2)), INTERNAL)

    def test_finished(t):
        before = lambda s: s.encrypted_extensions() + s.certificate() + s.verify()
        t.after_hello(lambda s: before(s) + s.finished(bytes(32)), DECRYPT, DAMAGED)
        t.after_hello(lambda s: before(s) + message(20, s.mac(s.server)[:31]), DECODE)
        t.after_hello(lambda s: before(s) + message(20, s.mac(s.server) + b"\0"), DECODE)
        t.after_hello(lambda s: before(s) + message(20, s.mac(s.client)), DECRYPT, DAMAGED)

    def test_order(t):
        """Each message left out, twice, or exchanged with another one"""
        names = "encrypted_extensions", "certificate", "verify", "finished"
        orders = [names[:i] + names[i + 1:] for i in range(4)] + [names[:i + 1] + names[i:] for i in range(3)]
        orders += [(*names[:i], names[j], *names[i + 1:j], names[i], *names[j + 1:]) for i in range(4) for j in range(i + 1, 4)]
        orders += [("request", *names), (names[0], "request", "request", *names[1:]), (*names[:2], "request", *names[2:])]
        for order in orders:
            with t.subTest(order):
                expect = UNEXPECTED
                if order == names[:3]:
                    s = t.server()
                    t.p.take(PLAIN, s.server_hello())
                    state = t.p.take(HANDSHAKE, b"".join(getattr(s, name)() for name in order))
                    t.assertEqual((state.alert, state.done), (0, False))  # it waits for the rest
                else:
                    t.after_hello(lambda s: b"".join(getattr(s, name)() for name in order), expect)

    def test_levels(t):
        """A message must end its record before the keys change, and needs the right keys"""
        s = t.server()
        t.ends(t.p.take(PLAIN, s.server_hello() + s.encrypted_extensions()), UNEXPECTED, PROTOCOL)
        s = t.server()
        t.ends(t.p.take(HANDSHAKE, s.server_hello()), UNEXPECTED, PROTOCOL)
        s = t.server()
        t.p.take(PLAIN, s.server_hello())
        t.ends(t.p.take(PLAIN, s.encrypted_extensions()), UNEXPECTED, PROTOCOL)
        s = t.server()
        t.p.take(PLAIN, s.server_hello())
        flight = s.encrypted_extensions() + s.certificate() + s.verify() + s.finished()
        t.assertEqual(t.p.take(HANDSHAKE, flight + message(4, b"")).alert, UNEXPECTED)
        for first in b"\0\0\0\0", b"\1\0\0\0", b"\x0b", b"\xfe\0\0\x20":
            t.server()
            t.ends(t.p.take(PLAIN, first.ljust(4, b"\0")), UNEXPECTED, PROTOCOL)

    def done(t, suite):
        s = t.server(suite)
        t.p.take(PLAIN, s.server_hello())
        t.assertTrue(t.p.take(HANDSHAKE, s.encrypted_extensions() + s.certificate() + s.verify() + s.finished(), 50).done)
        t.assertEqual([x[3] for x in t.p.secrets], [s.server_application, s.client_application])
        return s

    def test_later(t):
        ticket = message(4, bytes(8) + vector(b"n", 1) + vector(bytes(3000), 2) + bytes(2))
        for suite in AES128, AES256, CHACHA:
            for cut in 1, 3, 10000:
                s = t.done(suite)
                theirs, ours = s.server_application, s.client_application
                t.assertEqual(t.p.later(ticket + ticket, cut).alert, 0)
                t.assertFalse(t.p.state.inside)
                for asked in 0, 1, 1, 0:
                    t.assertEqual(t.p.later(message(24, bytes([asked])), cut).alert, 0)
                    theirs = s.update(theirs)
                    want = [("secret", APPLICATION, 0, theirs)]
                    if asked:
                        ours = s.update(ours)
                        want += [("message", APPLICATION, message(24, b"\0")), ("secret", APPLICATION, 1, ours)]
                    got = [(e[0], e[1], e[2], e[4][:s.size]) if e[0] == "secret" else e for e in t.p.order]
                    t.assertEqual(got, want)
        for data, alert in ((message(24, b"\2"), ILLEGAL), (message(24, b""), DECODE), (message(24, b"\0\0"), DECODE),
                            (message(24, b"\0") + ticket, UNEXPECTED), (message(13, b"\0\0\0"), UNEXPECTED), (message(20, bytes(32)), UNEXPECTED),
                            (message(0, b""), UNEXPECTED), (message(2, b""), UNEXPECTED)):
            t.done(AES128)
            t.assertEqual(t.p.later(data).alert, alert)
        t.done(AES128)
        t.assertTrue(t.p.later(ticket[:-1]).inside)


class Sessions(Case):
    """Going on with a server"""

    @classmethod
    def setUpClass(c):
        files = ca.server()
        c.key, c.chain = load_key(files[1]), der(files[0])

    def ticket(t, s, nonce=b"n", data=b"ticket", seconds=7200, add=0x12345678, more=(), now=None, cut=1 << 20):
        """Gives the client one. Returns its PSK"""
        body = number(seconds, 4) + number(add, 4) + vector(nonce, 1) + vector(data, 2) + extensions(more)
        t.assertEqual(t.p.later(message(4, body), cut, now).alert, 0)
        return s.resumption(nonce)

    def flight(t, s, old):
        m = s.encrypted_extensions()
        if not old:
            m += s.certificate() + s.verify()
        t.assertTrue(t.p.take(HANDSHAKE, m + s.finished()).done, t.p.state)
        s.add(t.p.messages[-1][1])
        t.assertEqual(t.p.state.resumed, old)
        return s

    def full(t, suite=AES128, **start):
        s = Server(t.p.start(NAME, **start), t.key, t.chain, suite)
        t.p.take(PLAIN, s.server_hello())
        return t.flight(s, False)

    def old(t, psk, suite=AES128, binder=True, **start):
        """Goes on with it"""
        s = Server(t.p.start(NAME, **start), t.key, t.chain, suite, psk)
        t.assertEqual(s.binder_good(), binder)
        t.p.take(PLAIN, s.server_hello(more=[(41, b"\0\0")]))
        return t.flight(s, True) if binder else s

    def offers(t, name=NAME, **start):
        return 41 in Hello(t.p.start(name, **start)).extensions

    def test_right(t):
        for suite in AES128, AES256, CHACHA:
            for cut in 1, 5, 1 << 20:
                psk = t.ticket(t.full(suite), cut=cut)
                for _ in range(3):  # each connection gets the next one
                    psk = t.ticket(t.old(psk, suite), data=os.urandom(512))
                t.assertTrue(t.offers())

    def test_hello(t):
        now = int(time.time())
        t.ticket(t.full(now=now), now=now + 1)
        h = Hello(t.p.start(NAME, now=now + 11))
        t.assertEqual(list(h.extensions)[-1], 41)
        t.assertEqual(h.extensions[45], b"\1\1")  # never without a new key exchange
        t.assertEqual(h.extensions[41][:-35], vector(vector(b"ticket", 2) + number(0x12345678 + 10000, 4), 2))

    def test_once(t):
        t.ticket(t.full())
        t.assertEqual([t.offers(), t.offers()], [True, False])
        t.ticket(t.full())
        t.assertEqual([t.offers("other.test"), t.offers(port=444), t.offers()], [False, False, True])

    def test_two_servers(t):
        for port in 1, 2, 3:  # only the last two are kept
            t.ticket(t.full(port=port))
        t.assertEqual([t.offers(port=port) for port in (1, 2, 3)], [False, True, True])

    def test_time(t):
        now, day = int(time.time()), 24 * 3600
        for seconds, after, good in (100, 99, True), (100, 100, False), (0, 0, False), (1 << 31, day - 1, True), (1 << 31, day, False), (100, -1, False):
            t.ticket(t.full(now=now), seconds=seconds, now=now)
            t.assertEqual(t.offers(now=now + after), good, (seconds, after))
        # Going on does not extend the time since the certificate was checked
        psk = t.ticket(t.full(now=now), seconds=1 << 31, now=now)
        t.ticket(t.old(psk, now=now + 20 * 3600), seconds=1 << 31, now=now + 20 * 3600)
        t.assertFalse(t.offers(now=now + day))
        psk = t.ticket(t.full(now=now), seconds=1 << 31, now=now)
        t.ticket(t.old(psk, now=now + 20 * 3600), seconds=1 << 31, now=now + 20 * 3600)
        t.assertTrue(t.offers(now=now + day - 1))
        # Neither does it live longer than the certificate
        files = ca.server(end=time.strftime("%Y%m%d%H%M%SZ", time.gmtime(now + 1000)))
        t.key, t.chain = load_key(files[1]), der(files[0])
        for after, good in (999, True), (1000, False):
            t.ticket(t.full(now=now), seconds=7200, now=now)
            t.assertEqual(t.offers(now=now + after), good)

    def test_not_taken(t):
        """The server wants a full handshake all the same"""
        t.ticket(t.full())
        s = Server(t.p.start(NAME), t.key, t.chain, AES256)
        t.p.take(PLAIN, s.server_hello())
        t.flight(s, False)
        t.ticket(t.full())
        s = Server(t.p.start(NAME), t.key, t.chain)
        t.p.take(PLAIN, s.server_hello())
        t.ends(t.p.take(HANDSHAKE, s.encrypted_extensions() + s.finished()), UNEXPECTED, PROTOCOL)  # without the certificate

    def test_retry(t):
        for suite, other, offered in (AES128, AES128, True), (AES128, CHACHA, True), (AES256, AES256, True), (AES128, AES256, False), (AES256, AES128, False):
            psk = t.ticket(t.full(suite), data=bytes(512))
            s = Server(t.p.start(NAME), t.key, t.chain, other, psk if offered else None)
            t.p.take(PLAIN, s.retry([(43, b"\3\4"), (51, number(P256, 2)), (44, vector(bytes(300), 2))]))
            s.again(t.p.messages[0][1])
            t.assertEqual(41 in s.hello.extensions, offered)
            if offered:
                t.assertTrue(s.binder_good())
            t.p.take(PLAIN, s.server_hello(more=[(41, b"\0\0")] if offered else []))
            t.flight(s, offered)

    def test_longest_hello(t):
        name = ".".join(["n" * 31] * 4)  # 127 bytes
        files = ca.server(name=name)
        s = Server(t.p.start(name, record_max=1024), load_key(files[1]), der(files[0]))
        t.p.take(PLAIN, s.server_hello())
        psk = t.ticket(t.flight(s, False), data=bytes(512))
        s = Server(t.p.start(name, record_max=1024), t.key, t.chain, psk=psk)
        retry = s.retry([(43, b"\3\4"), (51, number(P256, 2)), (44, vector(bytes(930), 2))])
        t.assertEqual(len(retry), 1024)  # the longest that is taken
        t.p.take(PLAIN, retry)
        s.again(t.p.messages[0][1])
        t.assertTrue(s.binder_good())
        t.p.take(PLAIN, s.server_hello(more=[(41, b"\0\0")]))
        t.flight(s, True)

    def test_wrong(t):
        for body, suite, alert in (b"\0\1", AES128, ILLEGAL), (b"\0", AES128, DECODE), (b"\0\0\0", AES128, DECODE), (b"\0\0", AES256, ILLEGAL):
            psk = t.ticket(t.full())
            s = Server(t.p.start(NAME), t.key, t.chain, suite, psk)
            t.ends(t.p.take(PLAIN, s.server_hello(more=[(41, body)])), alert, PROTOCOL)
        psk = t.ticket(t.full())
        s = Server(t.p.start(NAME), t.key, t.chain, AES128, psk)
        t.ends(t.p.take(PLAIN, s.server_hello(items=[(43, b"\3\4"), (41, b"\0\0")])), MISSING, PROTOCOL)  # no new key exchange
        # A server that does not know the secret
        t.ticket(t.full())
        s = t.old(bytes(32), binder=False)
        t.p.take(HANDSHAKE, s.encrypted_extensions() + s.finished())
        t.ends(t.p.state, DECRYPT, DAMAGED)
        for name in "request", "certificate":
            psk = t.ticket(t.full())
            s = Server(t.p.start(NAME), t.key, t.chain, AES128, psk)
            t.p.take(PLAIN, s.server_hello(more=[(41, b"\0\0")]))
            t.ends(t.p.take(HANDSHAKE, s.encrypted_extensions() + getattr(s, name)()), UNEXPECTED, PROTOCOL)

    def test_tickets(t):
        for body in b"", b"\0", bytes(8) + b"\0\0\0\0\0", bytes(8) + b"\0\0\1x", bytes(8) + b"\0\0\1x\0\1", bytes(8) + b"\0\0\1x\0\0\0", bytes(8) + b"\5x":
            t.full()
            t.assertEqual(t.p.later(message(4, body)).alert, DECODE, body)
            t.assertFalse(t.offers())
        for how in {"data": bytes(513)}, {"nonce": bytes(49)}, {"more": [(42, bytes(2000))]}:  # not kept
            t.ticket(t.full(), **how)
            t.assertFalse(t.offers())
        psk = t.ticket(t.full(), nonce=bytes(48), more=[(42, bytes(4))])
        t.old(psk)
        s = t.full()
        t.ticket(s, b"1", b"first")
        t.old(t.ticket(s, b"2", b"second"))  # the last one counts


class Decisions(Case):
    """The program decides about the server. tls_client_native.py has more, for the part that both handshakes use"""

    NOT_TRUSTED, EXPIRED, OTHER_NAME = TRUST, DATE, WRONG_NAME  # what the program is told: hs_error_t

    def talk(t, files, name=NAME, pin=None, key=None, psk=None, **start):
        """Returns the PSK of the next ticket"""
        s = Server(t.p.start(name, pin=pin, **start), load_key(key or files[1]), der(files[0]), psk=psk)
        t.p.take(PLAIN, s.server_hello(more=[(41, b"\0\0")] if psk else []))
        m = s.encrypted_extensions() + (b"" if psk else s.certificate() + s.verify())
        t.p.take(HANDSHAKE, m + s.finished())
        if t.p.state.done:
            s.add(t.p.messages[-1][1])
            t.assertEqual(t.p.later(message(4, number(7200, 4) + bytes(4) + vector(b"", 1) + vector(b"x", 2) + bytes(2))).alert, 0)
            return s.resumption(b"")

    def decided(t):
        found, t.p.decisions = t.p.decisions, []
        return found

    def test_allowed(t):
        at = Path(folder.name)
        old = {"end": "20251231000000Z"}
        for files, name, fault in ((ca.server(), NAME, 0), (ca.server("rsa2048"), NAME, 0), (ca.server("P-384"), NAME, 0), (ca.server(), "other.test", t.OTHER_NAME),
                                   (ca.server(**old), NAME, t.EXPIRED), (Authority.itself(at / "itself"), NAME, t.NOT_TRUSTED),
                                   (Authority.itself(at / "itself_rsa", "rsa2048"), NAME, t.NOT_TRUSTED)):
            pin = key_hash(files[0])
            t.talk(files, name, pin)
            t.assertTrue(t.p.state.done, t.p.state)
            t.assertEqual(t.decided(), [(fault, pin)])
            t.talk(files, name, "00" * 32)
            t.assertEqual(t.decided()[-1], (fault, pin))
            t.ends(t.p.state, *{0: (UNKNOWN_CA, TRUST), t.NOT_TRUSTED: (UNKNOWN_CA, TRUST), t.EXPIRED: (EXPIRED, DATE),
                                t.OTHER_NAME: (BAD_CERTIFICATE, WRONG_NAME)}[fault])

    def test_shown_certificate_without_its_key(t):
        for mine in ca.server(), Authority.itself(Path(folder.name) / "mine"):
            t.talk(mine, pin=key_hash(mine[0]), key=ca.server()[1])
            t.ends(t.p.state, DECRYPT, DAMAGED)

    def test_old_sessions(t):
        files = ca.server()
        pin, offers = key_hash(files[0]), lambda **start: 41 in Hello(t.p.start(NAME, **start)).extensions
        psk = t.talk(files, pin=pin, psk=t.talk(files))
        t.assertEqual((t.p.state.resumed, t.decided()), (True, [(0, pin)]))
        t.talk(files, psk=psk)  # one that our own check allows is for all
        t.assertTrue(t.p.state.resumed)
        t.assertFalse(offers(pin="00" * 32))
        t.assertEqual(t.decided(), [(0, pin)])

    def test_allowed_session_is_not_for_others(t):
        files = Authority.itself(Path(folder.name) / "allowed")
        pin, offers = key_hash(files[0]), lambda **start: 41 in Hello(t.p.start(NAME, **start)).extensions
        t.talk(files, pin=pin)
        t.assertFalse(offers())
        t.decided()
        psk = t.talk(files, pin=pin)
        t.decided()
        t.talk(files, pin=pin, psk=psk)  # its tickets are not for others either
        t.assertEqual((t.p.state.resumed, t.decided()), (True, [(t.NOT_TRUSTED, pin)]))
        t.assertFalse(offers())


class Changed(Case):
    """A good handshake again with the same numbers of the client, and with damaged messages"""

    def setUp(t):
        super().setUp()
        files = ca.server(intermediate="P-256")
        s = Server(t.p.start(NAME, SEED), load_key(files[1]), der(files[0]))
        t.messages = [(PLAIN, s.retry([(43, b"\3\4"), (51, number(P256, 2)), (44, vector(b"cookie", 2))]))]
        t.p.take(*t.messages[0])
        s.again(t.p.messages[0][1])
        t.messages.append((PLAIN, s.server_hello()))
        t.messages += [(HANDSHAKE, m()) for m in (lambda: s.encrypted_extensions([(0, b"")]), s.request, s.certificate, s.verify, s.finished)]
        t.assertTrue(t.replay(t.messages).done)

    def replay(t, messages, cut=1 << 20):
        t.p.start(NAME, SEED)
        for level, data in messages:
            if t.p.state.alert or t.p.state.done:
                break
            t.p.take(level, data, cut)
        return t.p.state

    def with_one(t, i, data):
        return [*t.messages[:i], (t.messages[i][0], data), *t.messages[i + 1:]]

    def bad(t, messages, info, cut=1 << 20):
        state = t.replay(messages, cut)
        t.assertFalse(state.done, info)
        t.assertNotIn(APPLICATION, [s[0] for s in t.p.secrets], info)
        return state

    def after_finished(t, more, cut):
        """The right Finished, and more in its record. The handshake is done by then, and the alert ends the connection"""
        state = t.replay(t.with_one(len(t.messages) - 1, t.messages[-1][1] + more), cut)
        t.assertEqual((state.done, state.alert), (True, 10 if more else 0), (more, cut))

    def test_after_finished(t):
        for more in b"", b"\0", b"\4\0\0", t.messages[-1][1], bytes(1000):
            for cut in 1, 3, len(t.messages[-1][1]), 100000:
                t.after_finished(more, cut)

    def test_cut(t):
        for cut in range(1, 80):
            t.assertTrue(t.replay(t.messages, cut).done, cut)

    def test_every_byte(t):
        rng = random.Random(2)
        for i, (_, data) in enumerate(t.messages):
            for at in range(len(data)):
                changed = bytearray(data)
                changed[at] ^= 1 << rng.randrange(8)
                state = t.bad(t.with_one(i, bytes(changed)), (i, at), rng.choice((1, 5, 10000)))
                # A longer one can wait for bytes that do not come
                t.assertTrue(state.alert or 1 <= at < 4 or i == 0 or state.inside, (i, at, state))

    def test_lengths(t):
        for i, (_, data) in enumerate(t.messages):
            for n in range(len(data)):
                t.bad(t.with_one(i, data[:n]), (i, n))                            # cut off
                t.assertTrue(t.bad(t.with_one(i, message(data[0], data[4:n])), (i, n)).alert)  # shorter, with the right length
            for more in b"\0", data, bytes(70000):
                t.assertTrue(t.bad(t.with_one(i, message(data[0], data[4:] + more)), i).alert)

    def test_order(t):
        n = len(t.messages)
        for i in range(n):
            t.bad(t.messages[:i] + t.messages[i + 1:], i)
            t.assertTrue(t.replay(t.messages[:i + 1] + t.messages[i:]).alert or i == n - 1)
            for j in range(i + 1, n):
                m = list(t.messages)
                m[i], m[j] = m[j], m[i]
                t.assertTrue(t.bad(m, (i, j)).alert)

    def test_random(t):
        rng = random.Random(3)
        for k in range(20000):
            i = rng.randrange(len(t.messages))
            data = bytearray(t.messages[i][1])
            for _ in range(rng.randrange(1, 5)):
                at, what = rng.randrange(len(data)), rng.randrange(4)
                if what == 0:
                    data[at] = rng.choice((0, 1, 127, 128, 255, rng.randrange(256)))
                elif what == 1:
                    del data[at:at + rng.randrange(1, 20)]
                    data = data or bytearray(1)
                elif what == 2:
                    data[at:at] = rng.randbytes(rng.randrange(1, 20))
                else:
                    other = t.messages[rng.randrange(len(t.messages))][1]
                    data[at:at + 30] = other[:rng.randrange(1, 60)]
            if rng.randrange(2) and len(data) > 4:
                data[1:4] = (len(data) - 4).to_bytes(3, "big")
            cut = rng.choice((3, 100, 100000))
            if i == len(t.messages) - 1 and data.startswith(t.messages[i][1]):
                t.after_finished(bytes(data[len(t.messages[i][1]):]), cut)
            elif data != t.messages[i][1]:
                t.bad(t.with_one(i, bytes(data)), (k, i), cut)


if __name__ == "__main__":
    unittest.main()
