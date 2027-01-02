"""Tests the DTLS 1.3 client, firmware/tls/dtls, on this PC without a board: python tests/dtls_native.py
Against `openssl s_server -dtls1_3`, through a relay that loses, repeats, delays and changes datagrams. Needs a C compiler,
an openssl with DTLS 1.3 (3.6 has none, 4.1 has), BEARSSL_PATH, MICRO_ECC_PATH and the Python package cryptography."""

import contextlib
import os
from pathlib import Path
import queue
import select
import socket
import subprocess
import tempfile
import threading
import time
import unittest

from hs_client import DAMAGED, NAME as WRONG_NAME, PROTOCOL, TRUST, build
from tls_server import NAME, Authority, key_hash

SILENT = 7  # hs_error_t
AES128, AES256, CHACHA = 0x1301, 0x1302, 0x1303
TO_SERVER, TO_CLIENT = 0, 1
SOURCES = "dtls/dtls.c", "dtls/dtls_record.c", "aead.c"


def setUpModule():
    global folder, program, ca
    folder = tempfile.TemporaryDirectory()
    program = build(folder.name, "dtls_native.c", more=SOURCES)
    ca = Authority(folder.name, "root", "P-256")


def tearDownModule():
    folder.cleanup()


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Lines:
    """What a process writes, line by line, without waiting for more than asked"""

    def __init__(l, pipe):
        l.q = queue.Queue()
        threading.Thread(target=l.read, args=(pipe,), daemon=True).start()

    def read(l, pipe):
        for line in pipe:
            l.q.put(line.rstrip(b"\n"))
        l.q.put(None)

    def next(l, seconds):
        with contextlib.suppress(queue.Empty):
            return l.q.get(timeout=seconds)
        return b""


class Server:
    """OpenSSL's. What it gets is on its output, between what it tells about the connection, and it sends what it is given. A
    line with only Q or k or K is a command for it"""

    def __init__(s, files, *options, version="-dtls1_3"):
        s.port = free_port()
        others = Path(files[0]).read_text().partition("-----END CERTIFICATE-----\n")[2]
        if others:  # not the server's own, or it sends that twice
            rest = Path(files[0]).with_suffix(".rest")
            rest.write_text(others)
            options += "-cert_chain", rest
        s.p = subprocess.Popen(["openssl", "s_server", version, "-accept", "127.0.0.1:%d" % s.port, "-cert", files[0], "-key", files[1],
                                *map(str, options)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        s.lines = Lines(s.p.stdout)
        time.sleep(0.2)

    def send(s, text):
        s.p.stdin.write(text + b"\n")
        s.p.stdin.flush()

    def got(s, text, seconds=5):
        """Whether this line comes"""
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if s.lines.next(0.05) == text:
                return True
        return False

    def close(s):
        s.p.kill()
        s.p.wait()
        s.p.stdin.close()
        s.p.stdout.close()


class Relay:
    """Between the client and the server. rule(direction, count, datagram) gives the datagrams to pass on in its place, each
    with a delay in seconds; count is that of the datagrams of this direction"""

    def __init__(r, to_port, rule=None):
        r.rule = rule or (lambda direction, count, data: [(0, data)])
        r.front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        r.front.bind(("127.0.0.1", 0))
        r.port, r.to = r.front.getsockname()[1], ("127.0.0.1", to_port)
        r.backs, r.seen, r.counts, r.over = {}, [], [0, 0], False
        r.later = []  # (time, socket, address or None, data)
        r.thread = threading.Thread(target=r.run, daemon=True)
        r.thread.start()

    def run(r):
        while not r.over:
            ready = select.select([r.front, *r.backs.values()], [], [], 0.002)[0]
            for s in ready:
                with contextlib.suppress(ConnectionRefusedError):
                    data, address = s.recvfrom(4096)
                    if s is r.front:
                        if address not in r.backs:
                            r.backs[address] = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                            r.backs[address].connect(r.to)
                        r.take(TO_SERVER, data, r.backs[address], None)
                    else:
                        r.take(TO_CLIENT, data, r.front, next(a for a, b in r.backs.items() if b is s))
            now = time.monotonic()
            for item in [i for i in r.later if i[0] <= now]:
                r.later.remove(item)
                r.put(*item[1:])

    def take(r, direction, data, to, address):
        r.seen.append((direction, data))
        r.counts[direction] += 1
        for delay, out in r.rule(direction, r.counts[direction] - 1, data):
            if delay:
                r.later.append((time.monotonic() + delay, to, address, out))
            else:
                r.put(to, address, out)

    def put(r, to, address, data):
        with contextlib.suppress(ConnectionRefusedError):
            to.sendto(data, address) if address else to.send(data)

    def inject(r, data):
        """To the client that came last"""
        r.front.sendto(data, list(r.backs)[-1])

    def close(r):
        r.over = True
        r.thread.join()
        for s in (r.front, *r.backs.values()):
            s.close()


class Client:
    def __init__(c):
        c.p = subprocess.Popen([program], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        c.lines = Lines(c.p.stdout)
        name, key = ca.root().split()
        c.say("root %s %s" % (name, key))

    def say(c, line):
        c.p.stdin.write(line.encode() + b"\n")
        c.p.stdin.flush()

    def connect(c, port, name=NAME, now=None, pin=b""):
        c.say("connect %d %s %d %s %s" % (port, name, now or time.time(), os.urandom(32).hex(), pin.hex()))

    def event(c, seconds=5):
        """The next one as a list of words, [] = none in this time"""
        line = c.lines.next(seconds)
        assert line is not None, "the client has stopped"
        return line.decode().split()

    def send(c, text):
        c.say("send " + text.hex())

    def close(c):
        c.p.stdin.close()
        code = c.p.wait(10)
        c.p.stdout.close()
        return code


class Case(unittest.TestCase):
    def setUp(t):
        t.c = Client()
        t.ends = [lambda: t.assertEqual(t.c.close(), 0)]

    def tearDown(t):
        for end in t.ends:
            end()

    def server(t, *a, **k):
        s = Server(*a, **k)
        t.ends.append(s.close)
        return s

    def relay(t, s, rule=None):
        r = Relay(s.port, rule)
        t.ends.append(r.close)
        return r

    def shake(t, port, seconds=20, **k):
        """Returns the suite and whether an old session went on"""
        t.c.connect(port, **k)
        e = t.c.event(seconds)
        t.assertEqual(e[:1], ["done"], e)
        return int(e[1]), int(e[2])

    def fails(t, port, error, alert, seconds=5, **k):
        t.c.connect(port, **k)
        e = t.c.event(seconds)
        t.assertEqual(e[:3], ["error", str(error), str(alert)], e)
        return e

    def talk(t, s, text=b"a line of text", tries=1):
        """tries: OpenSSL drops text that comes before our Finished or before our ACK for its tickets, so after a loss there
        a program has to say it again, as with any datagram"""
        t.lines = getattr(t, "lines", 0) + 1
        text = b"%d " % t.lines + text
        for _ in range(tries):
            t.c.send(text + b"\n")
            if s.got(text, 2):
                break
        else:
            t.fail("the server did not get the text")
        s.send(text[::-1])
        t.assertEqual(t.c.event(), ["text", (text[::-1] + b"\n").hex()])


def handshakes(seen, direction):
    """Datagrams of this direction that carry messages of the handshake before it has keys"""
    return [d for way, d in seen if way == direction and d[0] == 22]


class OpenSSL(Case):
    def test_keys_and_suites(t):
        for kind in "P-256", "P-384", "rsa2048", "rsa4096":
            with t.subTest(kind):
                s = t.server(ca.server(kind))
                t.shake(s.port)
                t.talk(s)
        files = ca.server("rsa2048")
        for suite, number in ("TLS_AES_128_GCM_SHA256", AES128), ("TLS_AES_256_GCM_SHA384", AES256), ("TLS_CHACHA20_POLY1305_SHA256", CHACHA):
            for groups in "X25519", "P-256":
                with t.subTest(suite=suite, groups=groups):
                    s = t.server(files, "-ciphersuites", suite, "-groups", groups)
                    t.assertEqual(t.shake(s.port), (number, 0))
                    t.talk(s)
                    t.talk(s, os.urandom(600).hex().encode())

    def test_no_datagram_too_many(t):
        """A cookie, so two ClientHello; our Finished; and one ACK for both tickets"""
        s = t.server(ca.server("P-256"))
        r = t.relay(s)
        t.shake(r.port)
        t.talk(s)
        time.sleep(1.5)  # nobody sends anything again
        ours = [d for way, d in r.seen if way == TO_SERVER]
        t.assertEqual(len(handshakes(r.seen, TO_SERVER)), 2)
        t.assertEqual(len(ours), 2 + 1 + 1 + 1, [d[:1].hex() for d in ours])

    def test_long_chain_in_small_datagrams(t):
        for mtu in 1400, 300:
            with t.subTest(mtu=mtu):
                s = t.server(ca.server("rsa4096", intermediate="rsa4096"), "-mtu", mtu)
                r = t.relay(s)
                t.shake(r.port)
                t.talk(s)
                if mtu == 300:
                    t.assertGreater(sum(way == TO_CLIENT for way, d in r.seen), 12)

    def test_session(t):
        s = t.server(ca.server("P-256"))
        t.assertEqual(t.shake(s.port), (CHACHA, 0))
        t.talk(s)
        time.sleep(0.3)  # the tickets
        for _ in range(2):  # each connection gets new ones
            t.c.say("bye")
            t.assertEqual(t.shake(s.port), (CHACHA, 1))
            t.talk(s)
            time.sleep(0.3)

    def test_goodbye(t):
        s = t.server(ca.server("P-256"))
        t.shake(s.port)
        t.c.say("bye")  # the server answers with its own
        t.assertEqual(t.c.event(), ["goodbye"])

    def test_new_keys(t):
        for command in b"k", b"K":  # the server takes new keys, and with K it asks us to do so too
            with t.subTest(command):
                s = t.server(ca.server("P-256"))
                r = t.relay(s)
                t.shake(r.port)
                t.talk(s)
                for _ in range(3):
                    s.send(command)
                    time.sleep(0.3)
                    t.talk(s)
                    t.talk(s)


class Refused(Case):
    def test_certificates(t):
        s = t.server(ca.server("P-256", name="other.test"))
        t.fails(s.port, WRONG_NAME, 42)
        other = Authority(folder.name, "other", "P-256")
        s = t.server(other.server("P-256"))
        t.fails(s.port, TRUST, 48)
        s = t.server(ca.server("P-256", end="20250201000000Z"))
        t.fails(s.port, 4, 45)

    def test_program_decides(t):
        files = Authority.itself(ca.folder / "self")
        s = t.server(files)
        t.fails(s.port, TRUST, 48)
        s = t.server(files)
        t.shake(s.port, pin=bytes.fromhex(key_hash(files[0])))
        t.talk(s)

    def test_older_version(t):
        s = t.server(ca.server("P-256"), version="-dtls1_2")
        e = t.fails(s.port, PROTOCOL, 10)  # it answers with a HelloVerifyRequest, which 1.3 does not have
        t.assertEqual(e[3], "0")  # our alert

    def test_nobody_there(t):
        port = free_port()
        start = time.monotonic()
        t.fails(port, SILENT, 0, seconds=20)
        t.assertAlmostEqual(time.monotonic() - start, 15, delta=1)


class Damage(Case):
    """Each datagram of a handshake lost, twice, late; old ones once more; changed ones"""

    def count(t):
        s = t.server(ca.server("P-256", intermediate="P-256"), "-mtu", 500)
        r = t.relay(s)
        t.shake(r.port)
        t.talk(s)
        time.sleep(0.3)
        return r.counts

    def each(t, make_rule):
        counts = t.count()
        t.assertGreater(counts[TO_CLIENT], 6)
        for direction in TO_SERVER, TO_CLIENT:
            for which in range(counts[direction] - 1):  # the last one is text
                with t.subTest(direction=direction, which=which):
                    t.c.close()
                    t.c = Client()
                    s = t.server(ca.server("P-256", intermediate="P-256"), "-mtu", 500)
                    r = t.relay(s, make_rule(direction, which))
                    t.shake(r.port)
                    t.talk(s, tries=3)
                    t.talk(s)

    def test_lost(t):
        t.each(lambda direction, which: lambda way, count, data: [] if (way, count) == (direction, which) else [(0, data)])

    def test_twice(t):
        t.each(lambda direction, which: lambda way, count, data: [(0, data)] * (2 if (way, count) == (direction, which) else 1))

    def test_late(t):
        """After the two that follow it"""
        t.each(lambda direction, which: lambda way, count, data: [(0.05 if (way, count) == (direction, which) else 0, data)])

    def test_all_twice_and_late(t):
        s = t.server(ca.server("P-256", intermediate="P-256"), "-mtu", 500)
        r = t.relay(s, lambda way, count, data: [(0, data), (0.02, data), (0.3, data)])
        t.shake(r.port)
        for _ in range(3):
            t.talk(s)
        time.sleep(0.5)
        t.assertEqual(t.c.event(0.2), [])  # no text twice

    def test_replay(t):
        s = t.server(ca.server("P-256"))
        r = t.relay(s)
        t.shake(r.port)
        for _ in range(3):
            t.talk(s)
        time.sleep(0.2)
        for way, data in list(r.seen):
            if way == TO_CLIENT:
                r.inject(data)
        t.assertEqual(t.c.event(0.5), [])
        t.talk(s)

    def test_changed(t):
        """Next to each datagram of the server one with a bit changed, before it: the handshake goes on with the right one"""
        def rule(way, count, data):
            if way == TO_SERVER:
                return [(0, data)]
            bit = (count * 37 + 5) % (8 * len(data))
            bad = bytearray(data)
            bad[bit // 8] ^= 1 << bit % 8
            return [(0, bytes(bad)), (0.01, data)]

        for _ in range(8):
            s = t.server(ca.server("P-256", intermediate="P-256"), "-mtu", 500)
            r = t.relay(s, rule)
            t.c.connect(r.port)
            e = t.c.event(20)
            # A change in the answer to our ClientHello, which has no keys, ends the handshake. All others are dropped
            if e[0] == "done":
                t.talk(s)
            else:
                t.assertEqual(e[0], "error")
            t.c.close()
            t.c = Client()

    def test_noise(t):
        s = t.server(ca.server("P-256"))
        noise = [b"", b"\x16", b"\x2f", b"\x16\xfe\xfd" + bytes(10), b"\x2f" + bytes(40), b"\x2c\x00\x00\xff\xff" + bytes(30), os.urandom(100),
                 b"\x17\xfe\xfd" + bytes(8) + b"\x00\x01a", b"\x15\xfe\xfd" + bytes(8) + b"\x00\x02\x01\x28", b"\x1a\xfe\xfd" + bytes(12)]

        def rule(way, count, data):
            if way == TO_CLIENT:
                for n in noise:
                    r.inject(n)
            return [(0, data)]

        r = t.relay(s, rule)
        t.shake(r.port)
        t.talk(s)
        for n in noise:
            r.inject(n)
        t.talk(s)

    def test_alert_without_keys(t):
        """It counts before the server has answered, and only then: so a server that cannot speak with us need not let us wait"""
        alert = b"\x15\xfe\xfd" + bytes(8) + b"\x00\x02\x02\x28"
        s = t.server(ca.server("P-256"))
        r = t.relay(s, lambda way, count, data: [(0, alert)] if way == TO_CLIENT else [(0, data)])
        t.c.connect(r.port)
        t.assertEqual(t.c.event(), ["error", str(PROTOCOL), "40", "1"])
        t.c.close()
        t.c = Client()
        s = t.server(ca.server("P-256"))
        r = t.relay(s, lambda way, count, data: [(0, data), (0, alert)] if count else [(0, data)])  # after the ServerHello
        t.shake(r.port)
        for _ in range(3):
            r.inject(alert)
        t.talk(s)

    def test_wrong_cookie(t):
        s = t.server(ca.server("P-256"))

        def rule(way, count, data):
            if way == TO_SERVER and count == 1:  # the second ClientHello ends with the cookie
                data = data[:-40] + bytes([data[-40] ^ 1]) + data[-39:]
            return [(0, data)]

        r = t.relay(s, rule)
        t.c.connect(r.port)
        e = t.c.event(20)
        t.assertEqual(e[0], "error", e)


if __name__ == "__main__":
    unittest.main()
