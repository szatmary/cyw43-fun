"""Tests the server's handshake of TLS 1.3, firmware/tls/hs/server.c, on this PC without a board: python tests/hs_serve_native.py
Against OpenSSL, curl, Python's ssl, our own client and a client of its own that breaks the rules. Needs a C compiler, openssl
and curl with TLS 1.3, BEARSSL_PATH, MICRO_ECC_PATH and the Python package cryptography."""

import os
from pathlib import Path
import random
import select
import socket
import ssl
import struct
import subprocess
import tempfile
import time
import unittest

from cryptography import x509

from hs_client import APPLICATION, DAMAGED, HANDSHAKE, PLAIN, PROTOCOL, Connection, Program, build
from hs_serve import AES128, AES256, CHACHA, P384, Client, Listener, ServeProgram, identity
from hs_server import P256, X25519, message, number, vector
from tls_server import NAME, Authority

UNEXPECTED, FAILURE, ILLEGAL, DECODE, DECRYPT, VERSION, INTERNAL, MISSING = 10, 40, 47, 50, 51, 70, 80, 109  # alerts
SEED = bytes(range(32))


def setUpModule():
    global folder, program, client_program, ca, signed, alone
    folder = tempfile.TemporaryDirectory()
    program = build(folder.name, "hs_serve_native.c")
    client_program = build(folder.name)
    ca = Authority(folder.name, "root", "P-256")
    signed = ca.server("P-256", intermediate="P-256")  # with one authority between
    alone = Authority.itself(Path(folder.name) / "alone")


def tearDownModule():
    folder.cleanup()


class Case(unittest.TestCase):
    files = None  # of the certificate. None = signed

    def setUp(t):
        t.p = ServeProgram(program)
        t.assertTrue(t.p.identity(*identity(t.files or signed)))

    def tearDown(t):
        t.assertEqual(t.p.close(), 0)

    def ends(t, state, alert, error=PROTOCOL):
        t.assertEqual((state.alert, state.error, state.done), (alert, error, False))
        t.assertFalse([s for s in t.p.secrets if s[0] == APPLICATION])


class Listening(Case):
    def setUp(t):
        super().setUp()
        t.l = Listener(t.p)

    def tearDown(t):
        t.l.close()
        super().tearDown()

    def last(t):
        """What became of the last client"""
        for _ in range(500):
            if t.l.results:
                return t.l.results.pop()
            time.sleep(0.01)
        t.fail("no client came")

    def s_client(t, *options, text=b"a line of text", root=None, name=NAME):
        """OpenSSL's client sends a line. Returns all that it wrote"""
        p = subprocess.Popen(["openssl", "s_client", "-connect", "127.0.0.1:%d" % t.l.port, "-CAfile", root or ca.pem, "-verify_return_error",
                              "-verify_hostname", NAME, *(["-servername", name] if name else ["-noservername"]), *options],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        out, end = b"", time.time() + 10
        try:
            p.stdin.write(text + b"\n")
            p.stdin.flush()
            while text[::-1] not in out and time.time() < end and select.select([p.stdout], [], [], 0.1) is not None:
                if select.select([p.stdout], [], [], 0)[0]:
                    more = os.read(p.stdout.fileno(), 65536)
                    if not more:
                        break
                    out += more
        except BrokenPipeError:
            out += p.stdout.read()
        finally:
            p.stdin.close()
            p.wait(10)
            p.stdout.close()
        return out


class OpenSSL(Listening):
    def talk(t, *options, **more):
        out = t.s_client(*options, **more)
        t.assertIn(b"txet fo enil a", out, out.decode(errors="replace")[-600:])
        t.assertIn(b"Verification: OK", out)
        state = t.last()
        t.assertTrue(state.done, state)
        return out, state

    def test_suites_and_curves(t):
        for suite, number in ("TLS_AES_128_GCM_SHA256", AES128), ("TLS_AES_256_GCM_SHA384", AES256), ("TLS_CHACHA20_POLY1305_SHA256", CHACHA):
            for groups, hellos in ("X25519", 1), ("P-256", 1), ("P-384:X25519", 2), ("P-521:P-256", 2), ("X25519MLKEM768:X25519", 2), ("*X25519MLKEM768:*X25519", 1):
                with t.subTest(suite=suite, groups=groups):
                    out, state = t.talk("-ciphersuites", suite, "-groups", groups)
                    t.assertEqual(state.suite, number)
                    t.assertEqual(sum(m[0] == 1 for level, m in t.l.seen), hellos)

    def test_ours_first(t):
        _, state = t.talk()
        t.assertEqual(state.suite, CHACHA)

    def test_names(t):
        """One certificate for every name that is asked for, and for none"""
        for name in NAME, "other.test", None:
            t.talk(name=name)

    def test_alone(t):
        t.assertTrue(t.p.identity(*identity(alone)))
        t.talk(root=alone[0])
        t.assertNotIn(b"Verification: OK", t.s_client())  # nobody that it knows has signed it
        t.assertIn("alert", str(t.last()))

    def test_sessions(t):
        session = Path(folder.name) / "session"
        for options in [], ["-groups", "P-256"], ["-ciphersuites", "TLS_AES_256_GCM_SHA384"], ["-groups", "P-384:P-256"]:
            with t.subTest(options):
                out, state = t.talk("-sess_out", session, *options)
                t.assertFalse(state.resumed)
                for _ in range(3):
                    out, state = t.talk("-sess_in", session, "-sess_out", session, *options)
                    t.assertTrue(state.resumed)
                    t.assertIn(b"Reused, TLSv1.3", out)
        # A ticket for SHA-256 is of no use with SHA-384
        t.talk("-sess_out", session, "-ciphersuites", "TLS_AES_128_GCM_SHA256")
        out, state = t.talk("-sess_in", session, "-ciphersuites", "TLS_AES_256_GCM_SHA384")
        t.assertFalse(state.resumed)

    def test_nothing_in_common(t):
        for options, alert in (["-tls1_2"], VERSION), (["-groups", "P-384"], FAILURE), (["-sigalgs", "rsa_pss_rsae_sha256"], FAILURE):
            with t.subTest(options):
                out = t.s_client(*options)
                t.assertNotIn(b"txet fo enil a", out)
                t.assertEqual(t.last().alert, alert)

    def test_long_text(t):
        text = os.urandom(6000).hex().encode()
        t.assertIn(text[::-1], t.s_client(text=text))


class Others(Listening):
    def test_curl(t):
        for options in [], ["--tls13-ciphers", "TLS_AES_256_GCM_SHA384"], ["--curves", "P-256"]:
            with t.subTest(options):
                r = subprocess.run(["curl", "-sS", "--cacert", ca.pem, "--resolve", "%s:%d:127.0.0.1" % (NAME, t.l.port),
                                    *options, "https://%s:%d/page" % (NAME, t.l.port)], capture_output=True, timeout=20)
                t.assertEqual((r.returncode, r.stdout), (0, Listener.PAGE), r.stderr)
                t.assertTrue(t.last().done)

    def test_curl_checks_the_name(t):
        r = subprocess.run(["curl", "-sS", "--cacert", ca.pem, "--resolve", "other.test:%d:127.0.0.1" % t.l.port,
                            "https://other.test:%d/page" % t.l.port], capture_output=True, timeout=20)
        t.assertNotEqual(r.returncode, 0)

    def setUp(t):
        super().setUp()
        t.context = ssl.create_default_context(cafile=str(ca.pem))
        t.context.verify_flags &= ~ssl.VERIFY_X509_STRICT  # the certificates of tls_server.py have no key identifiers

    def python(t, session=None, name=NAME, **limits):
        context = t.context  # a session belongs to it
        for key, value in limits.items():
            setattr(context, key, value)
        with socket.create_connection(("127.0.0.1", t.l.port)) as plain, context.wrap_socket(plain, server_hostname=name, session=session) as s:
            s.sendall(b"a line of text\n")
            t.assertEqual(s.recv(100), b"txet fo enil a\n")
            s.sendall(b"another\n")  # the ticket has come by now
            t.assertEqual(s.recv(100), b"rehtona\n")
            return s.session, s.session_reused, s.cipher()

    def test_python(t):
        session, reused, cipher = t.python()
        t.assertEqual((reused, cipher[1]), (False, "TLSv1.3"))
        t.assertTrue(t.last().done)
        for _ in range(3):
            session, reused, _ = t.python(session)
            t.assertTrue(reused)
            t.assertTrue(t.last().resumed)

    def test_python_refuses(t):
        t.assertRaises(ssl.SSLCertVerificationError, t.python, name="other.test")
        t.assertIn("alert", str(t.last()))
        t.assertRaises(ssl.SSLError, t.python, maximum_version=ssl.TLSVersion.TLSv1_2)
        t.assertEqual(t.last().alert, VERSION)

    def test_our_client(t):
        """firmware/tls/hs with itself, also with a session, and cut into single bytes"""
        p = Program(client_program)
        name, key = ca.root().split()
        p.root(bytes.fromhex(name), bytes.fromhex(key))
        for cut, resumed in (1 << 20, False), (1 << 20, True), (1, True), (7, True):
            c = Connection(p, t.l.port, NAME, cut=cut)
            try:
                state = c.shake()
                t.assertEqual((state.alert, state.done, state.resumed), (0, True, resumed), state)
                for text in b"a line of text", os.urandom(3000).hex().encode():
                    c.send(text + b"\n")
                    t.assertEqual(c.receive(len(text) + 1), text[::-1] + b"\n")
            finally:
                c.close()
            t.assertEqual(t.last().resumed, resumed)
        t.assertEqual(p.close(), 0)


class Messages(Case):
    """Without records"""

    def setUp(t):
        super().setUp()
        t.p.start(SEED)
        t.c = Client(x509.load_pem_x509_certificate(Path(ca.pem).read_bytes()))

    def flight(t, state=None):
        return b"".join(m for level, m in t.p.messages if level != APPLICATION)

    def shake(t, cut=1 << 20, **hello):
        """A whole handshake. Returns the tickets"""
        t.p.take(PLAIN, t.c.hello(**hello), cut)
        kinds = t.c.take(t.flight())
        if kinds == ["retry"]:
            t.p.take(PLAIN, t.c.hello(**{**hello, "groups": (t.c.group,), "shares": None}), cut)
            kinds += t.c.take(t.flight())
        t.assertFalse(t.p.state.done)
        state = t.p.take(HANDSHAKE, t.c.finished(), cut)
        t.assertEqual((state.alert, state.done), (0, True), state)
        t.assertEqual([(level, ours, secret.hex()) for level, ours, _, secret in t.p.secrets],
                      [(APPLICATION, 0, t.c.client_application.hex()), (APPLICATION, 1, t.c.server_application.hex())])
        t.kinds = kinds
        return t.c.tickets(b"".join(m for level, m in t.p.messages if level == APPLICATION))

    def again(t, now=None):
        t.p.start(os.urandom(32), now)
        t.c = Client(t.c.root)



class Rules(Messages):
    """What the server has to say to each message"""

    def test_whole(t):
        for suite in AES128, AES256, CHACHA:
            for group in X25519, P256:
                for cut in 1 << 20, 1, 5:
                    with t.subTest(suite=suite, group=group, cut=cut):
                        t.again()
                        t.assertEqual(len(t.shake(cut, suites=(suite,), groups=(group,))), 1)
                        t.assertEqual(t.kinds, [2, 8, 11, 15, 20])
                        t.assertEqual(t.p.state.suite, suite)

    def test_retry(t):
        t.shake(groups=(P384, P256), suites=(AES256,))
        t.assertEqual(t.kinds, ["retry", 2, 8, 11, 15, 20])
        t.again()
        t.shake(groups=(X25519, P256), shares=())  # no key at all: we ask for the one we like best
        t.assertEqual((t.kinds[0], t.c.group), ("retry", X25519))
        t.again()
        t.shake(groups=(P256, X25519), shares=(P256, X25519))  # our order, not the client's
        t.assertEqual(sorted(t.c.keys)[0:2], [P256, X25519])

    def test_retry_rules(t):
        for second, alert in ({"shares": (X25519,)}, ILLEGAL), ({"suites": (AES256,)}, ILLEGAL), ({"shares": ()}, ILLEGAL):
            with t.subTest(second):
                t.again()
                t.p.take(PLAIN, t.c.hello(groups=(P384, P256), suites=(AES256, AES128)))
                t.assertEqual(t.c.take(t.flight()), ["retry"])
                t.ends(t.p.take(PLAIN, t.c.hello(**{"groups": (P384, P256, X25519), "shares": (P256,), "suites": (AES256, AES128), **second})), alert)

    def test_hello(t):
        cases = [
            ({"versions": (0x0303,)}, VERSION), ({"without": (43,)}, VERSION), ({"versions": (0x0303, 0x0304, 0x7f1c)}, 0),
            ({"version": 0x0304}, ILLEGAL), ({"compression": b"\1"}, ILLEGAL), ({"compression": b"\0\1"}, ILLEGAL), ({"compression": b""}, ILLEGAL),
            ({"suites": (0x1304, 0xc02b)}, FAILURE), ({"suites": ()}, DECODE), ({"suites": (0x1a1a, AES128)}, 0),
            ({"session": bytes(33)}, DECODE), ({"session": b""}, 0), ({"session": b"\1"}, 0),
            ({"groups": (P384, 0x19)}, FAILURE), ({"groups": ()}, DECODE), ({"without": (10,)}, MISSING), ({"without": (51,)}, MISSING),
            ({"schemes": (0x0804, 0x0503)}, FAILURE), ({"schemes": ()}, DECODE), ({"without": (13,)}, MISSING),
            ({"name": None}, 0), ({"name": None, "more": [(0, b"")]}, DECODE), ({"name": None, "more": [(0, vector(b"", 2))]}, DECODE),
            ({"name": None, "more": [(0, vector(b"\0" + vector(b"", 2), 2))]}, DECODE),
            ({"more": [(10, vector(number(X25519, 2), 2))]}, ILLEGAL),  # an extension twice
            ({"more": [(0x7a7a, b""), (16, vector(vector(b"http/1.1", 1), 2)), (5, bytes(5))]}, 0),  # ones that we do not know
            ({"modes": ()}, DECODE), ({"modes": (0,)}, 0), ({"without": (45,)}, 0),
        ]
        for hello, alert in cases:
            with t.subTest(hello):
                t.again()
                if alert:
                    t.ends(t.p.take(PLAIN, t.c.hello(**hello)), alert)
                else:
                    t.shake(**hello)
                    t.assertEqual(t.p.state.middlebox, bool(hello.get("session", b"1")))

    def test_bad_key(t):
        for group, key in (X25519, bytes(31)), (P256, bytes(65)), (P256, b"\4" + bytes(64)), (P256, b"\4" + bytes(63)), (X25519, bytes(32)):
            with t.subTest(group=group, key=key):
                t.again()
                hello = t.c.hello(without=(51,), more=[(51, vector(number(group, 2) + vector(key, 2), 2))])
                t.ends(t.p.take(PLAIN, hello), ILLEGAL)
        t.again()
        t.ends(t.p.take(PLAIN, t.c.hello(without=(51,), more=[(51, vector(number(X25519, 2) + vector(b"", 2), 2))])), DECODE)

    def test_finished(t):
        t.p.take(PLAIN, t.c.hello())
        t.c.take(t.flight())
        right = t.c.mac(t.c.client)
        t.ends(t.p.take(HANDSHAKE, message(20, right[:-1] + bytes([right[-1] ^ 1]))), DECRYPT, DAMAGED)
        for wrong, alert in (message(20, right[:-1]), DECODE), (message(20, right + b"\0"), DECODE), (message(11, b"\0\0\0\0"), UNEXPECTED):
            t.again()
            t.p.take(PLAIN, t.c.hello())
            t.c.take(t.flight())
            t.ends(t.p.take(HANDSHAKE, wrong), alert)

    def test_order_and_levels(t):
        hello = t.c.hello()
        t.ends(t.p.take(HANDSHAKE, hello), UNEXPECTED)
        t.again()
        t.ends(t.p.take(PLAIN, message(20, bytes(32))), UNEXPECTED)
        t.again()
        t.p.take(PLAIN, t.c.hello())
        t.ends(t.p.take(PLAIN, t.c.sent), UNEXPECTED)  # a second ClientHello that nobody asked for
        t.again()
        t.p.take(PLAIN, t.c.hello())
        t.c.take(t.flight())
        t.ends(t.p.take(PLAIN, t.c.finished()), UNEXPECTED)
        t.again()
        t.p.take(PLAIN, t.c.hello())
        t.c.take(t.flight())
        t.assertEqual(t.p.take(HANDSHAKE, t.c.finished() + b"\x18").alert, UNEXPECTED)  # something behind the Finished, with the old keys
        t.again()
        t.shake()
        t.assertEqual(t.p.take(HANDSHAKE, t.c.finished()).alert, UNEXPECTED)

    def test_too_long(t):
        t.ends(t.p.take(PLAIN, t.c.hello(more=[(21, bytes(3100))])), INTERNAL)
        t.again()
        t.shake(more=[(21, bytes(2700))])  # padding, as much as fits

    def test_replay(t):
        """All that a client has sent, once more: the keys are new, so its Finished is worth nothing"""
        t.p.take(PLAIN, t.c.hello())
        t.c.take(t.flight())
        hello, finished = t.c.sent[:4 + int.from_bytes(t.c.sent[1:4], "big")], t.c.finished()
        t.assertTrue(t.p.take(HANDSHAKE, finished).done)
        t.p.start(os.urandom(32))
        t.assertEqual(t.p.take(PLAIN, hello).alert, 0)
        t.ends(t.p.take(HANDSHAKE, finished), DECRYPT, DAMAGED)

    def test_stops(t):
        """A client that says no more, after each message and inside of each: nothing happens, and nothing is done"""
        hello = t.c.hello()
        for n in 0, 1, 4, len(hello) - 1:
            t.again()
            state = t.p.take(PLAIN, hello[:n])
            t.assertEqual((state.alert, state.done, t.p.messages), (0, False, []))
        t.again()
        t.p.take(PLAIN, t.c.hello())
        t.c.take(t.flight())
        state = t.p.take(HANDSHAKE, t.c.finished()[:-1])
        t.assertEqual((state.alert, state.done, t.p.secrets), (0, False, []))

    def test_later(t):
        t.shake()
        update = t.c.update(t.c.client_application)
        t.assertEqual(t.p.later(bytes([24, 0, 0, 1, 1])).alert, 0)  # new keys, and the client wants ours too
        t.assertEqual([(ours, secret.hex()) for _, ours, _, secret in t.p.secrets],
                      [(0, update.hex()), (1, t.c.update(t.c.server_application).hex())])
        t.assertEqual(t.p.messages, [(APPLICATION, bytes([24, 0, 0, 1, 0]))])
        t.assertEqual(t.p.later(message(4, bytes(4) + bytes(4) + b"\0" + vector(b"ticket", 2) + b"\0\0")).alert, UNEXPECTED)  # only servers make them


class Sessions(Messages):
    def ticket(t, now=1000, **hello):
        t.again(now)
        return t.shake(**hello)[0]

    def go_on(t, ticket, now=1000, **hello):
        t.again(now)
        tickets = t.shake(ticket=ticket, **hello)
        return tickets[0]

    def test_right(t):
        for suite in AES128, AES256, CHACHA:
            with t.subTest(suite=suite):
                ticket = t.ticket(suites=(suite,))
                for _ in range(3):  # each time with the ticket of the last
                    ticket = t.go_on(ticket, suites=(suite,))
                    t.assertEqual((t.kinds, t.c.resumed, t.p.state.resumed), ([2, 8, 20], True, 1))
        first = t.ticket()
        t.go_on(first)
        t.go_on(first)  # the board keeps no list of them: nothing is sent before the new key exchange
        t.assertEqual(t.kinds, [2, 8, 20])

    def test_other_hash(t):
        ticket = t.ticket(suites=(CHACHA,))
        t.go_on(ticket, suites=(AES128,))  # the same hash
        t.assertTrue(t.p.state.resumed)
        t.again(1000)
        t.p.take(PLAIN, t.c.hello(ticket=ticket, suites=(AES256,)))  # its MAC is of the wrong hash, and is not looked at
        t.c.psk = None
        t.c.choose(AES256)
        t.assertEqual(t.c.take(t.flight()), [2, 8, 11, 15, 20])

    def full(t, ticket, now=1000, **hello):
        """The ticket is not taken, and the handshake goes on without it"""
        t.again(now)
        t.p.take(PLAIN, t.c.hello(ticket=ticket, **hello))
        t.assertEqual((t.p.state.alert, t.p.state.resumed), (0, 0), t.p.state)
        t.c.psk = None
        t.assertEqual(t.c.take(t.flight()), [2, 8, 11, 15, 20])
        t.assertTrue(t.p.take(HANDSHAKE, t.c.finished()).done)

    def test_time(t):
        ticket = t.ticket(now=1000)
        t.go_on(ticket, now=1000 + 24 * 3600 - 1)
        t.full(ticket, now=1000 + 24 * 3600)
        t.full(ticket, now=999)  # the clock was set back

    def test_not_ours(t):
        ticket = t.ticket()
        for n in range(0, len(ticket["data"]), 7):
            data = bytearray(ticket["data"])
            data[n] ^= 0x10
            t.full({**ticket, "data": bytes(data)})
        t.full({**ticket, "data": ticket["data"][:-1]})
        t.full({**ticket, "data": ticket["data"] + b"\0"})
        t.full(ticket, modes=(0,))  # without a new key exchange: not with us
        p = ServeProgram(program)  # another board, or this one after a start
        p.identity(*identity(signed))
        p.start(SEED, 1000)
        c = Client()
        p.take(PLAIN, c.hello())
        c.take(b"".join(m for level, m in p.messages))
        p.take(HANDSHAKE, c.finished())
        t.full(c.tickets(p.messages[0][1])[0])
        t.assertEqual(p.close(), 0)

    def test_rules(t):
        ticket = t.ticket()
        t.again(1000)
        t.ends(t.p.take(PLAIN, t.c.hello(ticket=ticket, mac=bytes(32))), DECRYPT, DAMAGED)
        t.again(1000)
        t.ends(t.p.take(PLAIN, t.c.hello(ticket=ticket, after=[(21, b"")])), ILLEGAL)  # not the last extension
        t.again(1000)
        t.ends(t.p.take(PLAIN, t.c.hello(ticket=ticket, without=(45,))), MISSING)
        offer = lambda tickets, macs: [(41, vector(tickets, 2) + vector(macs, 2))]
        one, mac = vector(ticket["data"], 2) + bytes(4), vector(bytes(32), 1)
        for more in (offer(b"", mac), offer(one, b""), offer(one[:-1], mac), offer(one, vector(bytes(31), 1)), offer(one + b"\0", mac),
                     offer(one + vector(b"", 2) + bytes(4), mac), offer(one, mac + b"\1"), [(41, vector(one, 2) + vector(mac, 2) + b"\0")]):
            with t.subTest(more):
                t.again(1000)
                t.ends(t.p.take(PLAIN, t.c.hello(more=more)), DECODE)

    def test_after_retry(t):
        ticket = t.ticket()
        t.again(1000)
        t.p.take(PLAIN, t.c.hello(ticket=ticket, groups=(P384, P256)))
        t.assertEqual(t.c.take(t.flight()), ["retry"])
        t.p.take(PLAIN, t.c.hello(ticket=ticket, groups=(P256,)))
        t.assertEqual(t.c.take(t.flight()), [2, 8, 20])
        t.assertTrue(t.p.take(HANDSHAKE, t.c.finished()).done)


class Identity(Case):
    def test_chains(t):
        secret, chain = identity(signed)
        t.assertFalse(t.p.identity(secret, []))
        t.assertFalse(t.p.identity(secret, [chain[0], b""]))
        t.assertTrue(t.p.identity(secret, chain[:1] * 6))
        t.assertFalse(t.p.identity(secret, chain[:1] * 9))  # more than a message may have
        t.p.start(SEED)
        t.ends(t.p.take(PLAIN, Client().hello()), INTERNAL)  # who does not ask gets no handshake either
        t.assertFalse(t.p.do(1, secret + b"\0\5abc").fits)


class Changed(Case):
    """Damaged messages. Whatever comes, nothing is read outside of the message (the sanitizer watches), and the handshake ends
    only with a Finished that fits to all that was sent"""

    def attempt(t, change):
        """change(hello) gives what is sent in its place. True = the handshake was done"""
        t.p.start(os.urandom(32))
        c = Client()
        hello = change(c.hello(suites=(AES128,)))
        c.sent = hello
        state = t.p.take(PLAIN, hello)
        if state.alert or not t.p.messages:
            t.assertFalse(state.done)
            return False
        try:
            if c.take(b"".join(m for level, m in t.p.messages)) == ["retry"]:
                return False
        except (AssertionError, KeyError, ValueError, IndexError, struct.error):
            return False  # it took the changed message for another one that is good too, and our client cannot follow
        state = t.p.take(HANDSHAKE, c.finished())
        t.assertEqual((state.alert, state.done), (0, True))
        return True

    def test_every_byte(t):
        size, done = len(Client().hello(suites=(AES128,))), 0
        for at in range(size):
            for bit in 1, 0x80:
                done += t.attempt(lambda h: h[:at] + bytes([h[at] ^ bit]) + h[at + 1:])
        t.assertGreater(done, 60)  # the random number, the session, names
        t.assertLess(done, size)

    def test_cut_and_longer(t):
        size = len(Client().hello(suites=(AES128,)))
        for at in range(4, size):
            t.assertFalse(t.attempt(lambda h: h[:1] + number(at - 4, 3) + h[4:at]))  # a shorter message
            t.assertFalse(t.attempt(lambda h: h[:at]))  # the rest never comes
        t.assertFalse(t.attempt(lambda h: h[:1] + number(len(h) - 3, 3) + h[4:] + b"\0"))

    def test_random(t):
        r = random.Random(1)
        for _ in range(3000):
            def change(h):
                h = bytearray(h)
                for _ in range(r.randint(1, 4)):
                    at = r.randrange(len(h))
                    kind = r.randrange(3)
                    if kind == 0:
                        h[at] = r.randrange(256)
                    elif kind == 1:
                        del h[at:at + r.randint(1, 8)]
                    else:
                        h[at:at] = r.randbytes(r.randint(1, 8))
                if r.random() < 0.7:  # with the right length, to get further in
                    h[1:4] = number(len(h) - 4, 3)
                return bytes(h)
            t.attempt(change)


if __name__ == "__main__":
    unittest.main()
