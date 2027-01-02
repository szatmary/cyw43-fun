"""Tests the MQTT engine of pico/mqtt on this PC, without a board: python tests/mqtt_native.py.

Needs a C compiler with AddressSanitizer. The broker is in this file; mosquitto is used too if it is installed."""

from collections import deque
import contextlib
import errno
import os
from pathlib import Path
import queue
import random
import select
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
LIMIT = 20  # seconds, for everything that should happen soon
TIMEOUT, CUT, PROTOCOL, CLIENT_ID, UNAVAILABLE, ACCESS = range(1, 7)  # mqtt_error_t
REPLY_MS = 1500  # of the whole client, shorter than normal
QOS1, RETAIN, AGAIN, TOO_BIG = 1, 2, 4, 8  # flags of a message


def setUpModule():
    global folder, program
    folder = tempfile.TemporaryDirectory()
    program = Path(folder.name) / "mqtt_native"
    sockets, engine, pc = ROOT / "pico/sockets", ROOT / "pico/mqtt", ROOT / "tests/pc"
    sources = [p for p in engine.glob("*.c") if p.name != "mqtt.c"]  # that one needs the chip
    compiler = ["cc", "-std=gnu11", "-g", "-O1", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
                "-fno-sanitize-recover=all", f"-I{engine}"]
    subprocess.run([*compiler, ROOT / "tests/mqtt_native.c", *sources, "-o", program], check=True)
    flags = ["-DCYW_NET_MQTT=1", "-DCYW_NET_RX_BYTES=4096", f"-DMQTT_REPLY_MS={REPLY_MS}", "-Wno-unused-parameter",
             "-Wno-sign-compare", f"-I{pc}", f"-I{sockets}"]
    subprocess.run([*compiler, *flags, ROOT / "tests/mqtt/program.c", engine / "mqtt.c", *sources, *pc.glob("*.c"),
                    sockets / "others.c", ROOT / "firmware/sockets/ping.c", "-o", folder.name + "/client"], check=True)


def tearDownModule():
    folder.cleanup()


# ---- The broker's side --------------------------------------------------------------------------

def length(n):
    out = b""
    while n > 127:
        out += bytes([n & 127 | 128])
        n >>= 7
    return out + bytes([n])


def packet(first, body=b""):
    return bytes([first]) + length(len(body)) + body


def text(s):
    s = s if isinstance(s, bytes) else s.encode()
    return len(s).to_bytes(2, "big") + s


def number(n):
    return n.to_bytes(2, "big")


def publish(topic, data, qos=0, id=1, retain=False, again=False):
    return packet(0x30 | again << 3 | qos << 1 | retain, text(topic) + (number(id) if qos else b"") + data)


CONNACK = packet(0x20, b"\0\0")
PINGREQ = (0xC0, b"")
DISCONNECT = (0xE0, b"")


class Peer:
    """One connection from the engine, packet by packet"""

    def __init__(self, listener):
        self.s, _ = listener.accept()
        self.s.settimeout(LIMIT)

    def exactly(self, n):
        data = b""
        while len(data) < n:
            part = self.s.recv(n - len(data))
            if not part:
                raise EOFError
            data += part
        return data

    def packet(self):
        first, n, shift = self.exactly(1)[0], 0, 0
        while True:
            b = self.exactly(1)[0]
            n |= (b & 127) << shift
            shift += 7
            if b < 128:
                return first, self.exactly(n)

    def message(self):
        """topic, data, id, again"""
        first, body = self.packet()
        assert first >> 4 == 3, (first, body)
        n = 2 + int.from_bytes(body[:2], "big")
        qos = first >> 1 & 3
        return body[2:n].decode(), body[n + 2 * qos:], int.from_bytes(body[n:n + 2 * qos], "big"), bool(first & 8)

    def send(self, data):
        self.s.sendall(data)

    def puback(self, id):
        self.send(packet(0x40, number(id)))

    def accept(self, session=False):
        first, body = self.packet()
        assert first == 0x10
        self.send(packet(0x20, bytes([session, 0])))
        return body

    def silent(self, seconds=0.1):
        self.s.settimeout(seconds)
        try:
            self.s.recv(1, socket.MSG_PEEK)
            return False
        except TimeoutError:
            return True
        finally:
            self.s.settimeout(LIMIT)

    def close(self):
        self.s.close()


def listens(port):
    with socket.socket() as s:
        return not s.connect_ex(("127.0.0.1", port))


def matches(filter, topic):
    f, t = filter.split("/"), topic.split("/")
    for i, part in enumerate(f):
        if part == "#":
            return True
        if i >= len(t) or part not in ("+", t[i]):
            return False
    return len(f) == len(t)


class Broker(threading.Thread):
    """A small real one for one client: sends its messages back. unreliable: forgets some answers, cuts connections"""

    def __init__(self, listener, unreliable=None):
        super().__init__(daemon=True)
        self.listener, self.dice = listener, unreliable
        self.filters, self.waits, self.got = {}, {}, []
        self.failed, self.connections, self.last_id = None, 0, 0
        self.start()

    def run(self):
        try:
            while True:
                peer = Peer(self.listener)
                self.connections += 1
                try:
                    if self.serve(peer):
                        return
                except (EOFError, ConnectionError):
                    pass
                finally:
                    peer.close()
        except Exception as e:
            self.failed = e

    def serve(self, peer):
        body = peer.accept(session=bool(self.filters))
        assert body[:7] == b"\0\4MQTT\4"
        for id, (topic, data) in self.waits.items():
            peer.send(publish(topic, data, 1, id, again=True))
        while True:
            first, body = peer.packet()
            if self.dice and self.dice.random() < 0.02:
                return False
            kind = first >> 4
            if kind == 3:
                self.on_message(peer, first, body)
            elif kind == 4:
                self.waits.pop(int.from_bytes(body, "big"), None)
            elif kind == 8:
                n = int.from_bytes(body[2:4], "big")
                assert first == 0x82 and len(body) == 5 + n
                self.filters[body[4:4 + n].decode()] = body[-1]
                peer.send(packet(0x90, body[:2] + body[-1:]))
            elif kind == 10:
                assert first == 0xA2
                self.filters.pop(body[4:].decode(), None)
                peer.send(packet(0xB0, body[:2]))
            elif kind == 12:
                peer.send(packet(0xD0))
            else:
                assert (first, body) == DISCONNECT, (first, body)
                return True

    def on_message(self, peer, first, body):
        n = 2 + int.from_bytes(body[:2], "big")
        topic, qos = body[2:n].decode(), first >> 1 & 3
        data = body[n + 2 * qos:]
        self.got.append((topic, data))
        if qos:
            peer.send(packet(0x40, body[n:n + 2]))
        for filter, most in self.filters.items():
            if not matches(filter, topic):
                continue
            self.last_id = self.last_id % 65535 + 1
            if min(qos, most):
                self.waits[self.last_id] = topic, data
            peer.send(publish(topic, data, min(qos, most), self.last_id))


# ---- The engine's side --------------------------------------------------------------------------

class Engine:
    def __init__(self, port, rx=1024, tx=1024, rx_chunk=65536, tx_chunk=65536, start=0):
        args = [program, "run", port, rx, tx, rx_chunk, tx_chunk, start]
        self.p = subprocess.Popen(list(map(str, args)), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True)
        self.lines, self.events = queue.Queue(), deque()
        self.errors = ""
        self.threads = [threading.Thread(target=self.read_out), threading.Thread(target=self.read_errors)]
        for t in self.threads:
            t.start()

    def read_out(self):
        for line in self.p.stdout:
            self.lines.put(line.split())
        self.lines.put(None)

    def read_errors(self):
        self.errors = self.p.stderr.read()

    def do(self, *words):
        self.p.stdin.write(" ".join(map(str, words)) + "\n")
        self.p.stdin.flush()

    def open(self, client="test", user="-", password="-", will="-", will_data=b"", will_qos=0, will_retain=0,
             persistent=0, keep_alive=0):
        self.do("open", client, user, password, will, will_data.hex() or "-", will_qos, will_retain, persistent, keep_alive)
        return int(self.event("opened")[0])

    def publish(self, topic, data, qos=0, retain=0):
        self.do("publish", topic, data.hex() or "-", qos, retain)

    def event(self, kind):
        """The next event of this kind; others stay"""
        for i, e in enumerate(self.events):
            if e[0] == kind:
                del self.events[i]
                return e[1:]
        end = time.monotonic() + LIMIT
        while True:
            try:
                e = self.lines.get(timeout=max(0, end - time.monotonic()))
            except queue.Empty:
                raise AssertionError(f"no {kind!r}, but {list(self.events)}") from None
            if e is None:
                self.threads[1].join()
                raise AssertionError(f"the engine has ended: {self.errors}")
            if e[0] == kind:
                return e[1:]
            self.events.append(e)

    def message(self):
        """topic, flags, data"""
        topic, flags, data = self.event("message")
        return topic, int(flags, 16), bytes.fromhex(data[:-1])

    def status(self):
        """connected, error, room, bytes in the send ring"""
        self.do("status")
        return tuple(map(int, self.event("status")))

    def until(self, condition):
        end = time.monotonic() + LIMIT
        while not condition(s := self.status()):
            assert time.monotonic() < end, s
        return s

    def end(self):
        self.p.stdin.close()
        code = self.p.wait(LIMIT)
        for t in self.threads:
            t.join()
        self.p.stdout.close()
        self.p.stderr.close()
        assert not code, self.errors


class Test(unittest.TestCase):
    def setUp(self):
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.listener.settimeout(LIMIT)
        self.addCleanup(self.listener.close)

    def engine(self, **sizes):
        e = Engine(self.listener.getsockname()[1], **sizes)
        self.addCleanup(e.end)
        return e

    def connected(self, sizes={}, **options):
        e = self.engine(**sizes)
        self.assertEqual(e.open(**options), 0)
        return e, self.connect(e)

    def connect(self, e, session=False):
        e.do("connect")
        peer = Peer(self.listener)
        self.addCleanup(peer.close)
        self.hello = peer.accept(session)
        self.assertEqual(e.event("connected"), [str(int(session))])
        return peer


class Connect(Test):
    def test_fields(self):
        self.connected(client="me", user="you", password="secret", will="gone", will_data=b"\0x", will_qos=1,
                       will_retain=1, persistent=1, keep_alive=300)
        self.assertEqual(self.hello, text("MQTT") + bytes([4, 0xEC]) + number(300) + text("me") + text("gone") +
                         text(b"\0x") + text("you") + text("secret"))

    def test_defaults(self):
        self.connected(client="-")
        self.assertEqual(self.hello, text("MQTT") + bytes([4, 2]) + number(60) + text("default-id"))

    def test_longest(self):
        e, _ = self.connected(client="c" * 200, user="u" * 200, password="p" * 87)
        self.assertEqual(self.hello[10:], text("c" * 200) + text("u" * 200) + text("p" * 87))

    def test_bad_options(self):
        e = self.engine()
        for options in [dict(password="p"), dict(will="a/+"), dict(will_data=b"x"), dict(will_qos=1),
                        dict(client="c" * 488), dict(will="w", will_qos=2)]:
            self.assertNotEqual(e.open(**options), 0, options)

    def test_refused(self):
        for code, error in enumerate([PROTOCOL, CLIENT_ID, UNAVAILABLE, ACCESS, ACCESS, PROTOCOL], 1):
            e = self.engine()
            e.open()
            e.do("connect")
            peer = Peer(self.listener)
            peer.packet()
            peer.send(packet(0x20, bytes([0, code])))
            self.assertEqual(e.event("failed"), [str(error)])
            peer.close()

    def test_no_answer(self):
        e = self.engine()
        e.open()
        e.do("connect")
        peer = Peer(self.listener)
        self.addCleanup(peer.close)
        peer.packet()
        e.do("time", 14999)
        self.assertEqual(e.status()[1], 0)
        e.do("time", 1)
        self.assertEqual(e.event("failed"), [str(TIMEOUT)])


class Messages(Test):
    def test_publish(self):
        e, peer = self.connected()
        for n in [0, 1, 117, 118, 1000]:  # around the second byte of the length
            data = bytes(i & 255 for i in range(n))
            e.publish("a/b", data, 0, 1)
            self.assertEqual(peer.packet(), (0x31, text("a/b") + data))
            e.publish("a/b", data, 1)
            first, body = peer.packet()
            self.assertEqual((first, body[5:][2:]), (0x32, data))
            self.assertNotEqual(e.status()[3], 0)
            peer.send(packet(0x40, body[5:7]))
            e.until(lambda s: s[3] == 0)

    def test_receive(self):
        e, peer = self.connected()
        e.do("read", 100)
        for n in [0, 1, 117, 118, 1000]:
            peer.send(publish("x", bytes(n), 0, retain=True))
            self.assertEqual(e.message(), ("x", RETAIN, bytes(n)))
            peer.send(publish("x", bytes(n), 1, 0x1234, again=True))
            self.assertEqual(e.message(), ("x", QOS1 | AGAIN, bytes(n)))
            self.assertEqual(peer.packet(), (0x40, b"\x12\x34"))

    def test_acknowledged_when_read(self):
        e, peer = self.connected()
        peer.send(publish("x", b"1", 1, 7) + publish("x", b"2", 1, 8))
        self.assertTrue(peer.silent())
        e.do("read", 1)
        self.assertEqual(peer.packet(), (0x40, number(7)))
        self.assertTrue(peer.silent())
        e.do("read", 1)
        self.assertEqual(peer.packet(), (0x40, number(8)))

    def test_too_big(self):
        e, peer = self.connected()
        e.do("read", 100)
        for topic, n in [("big", 1014), ("big", 70000), ("t" * 256, 0), ("t" * 300, 9), ("t" * 60000, 5)]:
            for qos in (0, 1):
                peer.send(publish(topic, bytes(n), qos, 5) + publish("next", b"ok"))
                self.assertEqual(e.message(), (topic[:255], TOO_BIG | qos, n.to_bytes(4, "little")))
                if qos:
                    self.assertEqual(peer.packet(), (0x40, number(5)))
                self.assertEqual(e.message(), ("next", 0, b"ok"))
        peer.send(publish("big", bytes(1011), 1, 6))  # the longest that fits
        self.assertEqual(e.message(), ("big", QOS1, bytes(1011)))

    def test_subscribe(self):
        e, peer = self.connected()
        e.do("subscribe", "a/#", 1, 77)
        first, body = peer.packet()
        self.assertEqual((first, body[2:]), (0x82, text("a/#") + b"\1"))
        peer.send(packet(0x90, body[:2] + b"\0"))
        self.assertEqual(e.event("answer"), ["77", "0"])
        e.do("subscribe", "b", 0, 78)
        peer.send(packet(0x90, peer.packet()[1][:2] + b"\x80"))
        self.assertEqual(e.event("answer"), ["78", "128"])
        e.do("unsubscribe", "a/#", 79)
        first, body = peer.packet()
        self.assertEqual((first, body[2:]), (0xA2, text("a/#")))
        peer.send(packet(0xB0, body[:2]))
        self.assertEqual(e.event("answer"), ["79", "0"])

    def test_many_wait(self):
        """Not more than MQTT_INFLIGHT without an answer; answers in any order"""
        e, peer = self.connected()
        for i in range(12):
            e.publish("t", bytes([i]), 1)
        first = [peer.message() for _ in range(8)]
        self.assertTrue(peer.silent())
        for m in reversed(first):
            peer.puback(m[2])
        rest = [peer.message() for _ in range(4)]
        for m in rest:
            peer.puback(m[2])
        self.assertEqual([m[1][0] for m in first + rest], list(range(12)))
        e.until(lambda s: s[3] == 0)

    def test_one_byte_at_a_time(self):
        """Both directions, in small rings whose indexes turn around"""
        e, peer = self.connected(dict(rx=512, tx=512, rx_chunk=1, tx_chunk=1, start=2**32 - 700))
        e.do("read", 1000)
        for i in range(40):
            data = random.Random(i).randbytes(i * 5)
            e.publish("to/broker", data, i & 1)
            topic, got, id, again = peer.message()
            self.assertEqual((topic, got, again), ("to/broker", data, False))
            if id:
                peer.puback(id)
            peer.send(publish("to/pico", data, i & 1, 1 + i))
            self.assertEqual(e.message(), ("to/pico", i & 1, data))
            if i & 1:
                self.assertEqual(peer.packet(), (0x40, number(1 + i)))

    def test_backpressure(self):
        e, peer = self.connected()
        count, size = 3000, 900
        sender = threading.Thread(target=lambda: [peer.send(publish("x", number(i) * (size // 2), 1, 1 + i))
                                                  for i in range(count)])
        sender.start()
        e.until(lambda s: s[2] < 200)
        time.sleep(0.2)
        self.assertTrue(sender.is_alive())  # 2.7 MB do not fit in the buffers of the PC
        for _ in range(4):  # silence of a broker that has to wait is no failure
            e.do("time", 9000)
        self.assertEqual(e.status()[:2], (1, 0))
        e.do("read", count)
        for i in range(count):
            self.assertEqual(peer.packet(), (0x40, number(1 + i)))
            self.assertEqual(e.message()[2][:2], number(i))
        sender.join()

    def test_close(self):
        e, peer = self.connected()
        for i in range(10):
            e.publish("t", bytes([i]), 1)
        peer.send(publish("late", b"x", 1, 9))
        e.until(lambda s: s[2] < 1020)
        e.do("close")
        peer.send(publish("later", bytes(5000), 1, 10))
        for i in range(10):
            self.assertEqual(peer.message()[1], bytes([i]))
        self.assertEqual(peer.packet(), DISCONNECT)
        self.assertEqual(e.event("closed"), ["0"])
        self.assertRaises((EOFError, ConnectionError), peer.packet)


class Failures(Test):
    def test_lost_acknowledgement(self):
        e, peer = self.connected(persistent=1)
        e.publish("t", b"zero", 0)
        e.publish("t", b"one", 1)
        e.publish("t", b"two", 1)
        e.publish("t", b"three", 0)
        sent = [peer.message() for _ in range(4)]
        peer.puback(sent[2][2])
        e.status()
        time.sleep(0.05)
        e.do("time", 15000)
        self.assertEqual(e.event("failed"), [str(TIMEOUT)])
        e.publish("t", b"four", 1)
        peer = self.connect(e, session=True)
        self.assertEqual(peer.message(), ("t", b"one", sent[1][2], True))
        topic, data, id, again = peer.message()
        self.assertEqual((data, again), (b"four", False))
        self.assertNotIn(id, (sent[1][2], sent[2][2]))
        peer.puback(sent[1][2])
        peer.puback(id)
        e.until(lambda s: s[3] == 0)

    def test_reconnect(self):
        e, peer = self.connected()
        e.do("subscribe", "never/answered", 1, 5)
        peer.packet()
        peer.send(publish("x", b"unread", 1, 3))
        peer.send(publish("x", b"half a message")[:-3])
        e.until(lambda s: s[2] < 1000)
        time.sleep(0.05)
        peer.close()
        self.assertEqual(e.event("failed"), [str(CUT)])
        for _ in range(3):
            peer = self.connect(e)
            self.assertTrue(peer.silent())  # no old subscription, no PUBACK for the old connection
            e.do("read", 1)
            peer.send(publish("x", b"new", 1, 3))
            self.assertEqual(e.message(), ("x", QOS1, b"new"))
            self.assertEqual(peer.packet(), (0x40, number(3)))
            peer.close()
            e.event("failed")

    def test_malformed(self):
        bad = {
            "type 0": b"\0\0", "type 15": b"\xf0\0", "from a client": packet(0xC0), "QoS 2": publish("x", b"", 2),
            "QoS 3": publish("x", b"", 3), "again with QoS 0": publish("x", b"", again=True),
            "length of 5 bytes": b"\x30\xff\xff\xff\xff\1", "no topic": publish("", b"x"),
            "topic behind the end": b"\x30\3\0\5x", "no room for a topic": b"\x30\1\0", "no number": b"\x32\3\0\1x",
            "number 0": publish("x", b"", 1, 0), "wildcard": publish("a/+", b""), "zero byte": publish("a\0b", b""),
            "flags": b"\x41\2\0\1", "short PUBACK": b"\x40\1\0", "long PINGRESP": b"\xd0\1\0",
            "unknown PUBACK": packet(0x40, b"\0\1"), "unknown SUBACK": packet(0x90, b"\0\1\0"), "second CONNACK": CONNACK,
        }
        for name, data in bad.items():
            for chunk in (1, 65536):
                with self.subTest(name, chunk=chunk):
                    e, peer = self.connected(dict(rx_chunk=chunk))
                    peer.send(publish("good", b"1") + data)
                    self.assertEqual(e.event("failed"), [str(PROTOCOL)])
                    e.do("read", 9)
                    self.assertEqual(e.message(), ("good", 0, b"1"))
                    peer.close()

    def test_malformed_start(self):
        for data in (publish("x", b""), packet(0xD0), packet(0x20, b"\1\0"), packet(0x20, b"\2\0"), packet(0x20, b"\0"),
                     b"HTTP/1.1 400 Bad Request\r\n"):
            with self.subTest(data):
                e = self.engine()
                e.open()
                e.do("connect")
                peer = Peer(self.listener)
                peer.packet()
                peer.send(data)
                self.assertEqual(e.event("failed"), [str(PROTOCOL)])
                peer.close()

    def test_wrong_answers(self):
        for kind in (0x90, 0xB0):  # right number, but it was a message
            e, peer = self.connected()
            e.publish("x", b"", 1)
            id = peer.message()[2]
            peer.send(packet(kind, number(id) + b"\0" * (kind == 0x90)))
            self.assertEqual(e.event("failed"), [str(PROTOCOL)])
            peer.close()

    def test_fuzz(self):
        seed = int(os.environ.get("MQTT_SEED", time.time_ns() & 0xFFFFFF))
        print(f"MQTT_SEED={seed}")
        runs = [subprocess.Popen([program, "fuzz", str(seed + i), "6000"], stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, text=True) for i in range(4)]
        for i, p in enumerate(runs):
            out = p.communicate()[0]
            self.assertEqual(p.returncode, 0, f"seed {seed + i}: {out}")


class Together(Test):
    """Against a whole broker that sends our own messages back"""

    def some_messages(self, count, seed):
        dice = random.Random(seed)
        return [(f"echo/{i}", dice.randbytes(dice.choice([0, 3, 50, 400]))) for i in range(count)]

    def exchange(self, e, count, seed):
        sent = self.some_messages(count, seed)
        for topic, data in sent:
            e.publish(topic, data, 1)
        self.assertEqual([e.message()[::2] for _ in sent], sent)
        return sent

    def test_echo(self):
        for chunk in (3, 65536):
            broker = Broker(self.listener)
            e = self.engine(rx=2048, tx=1024, rx_chunk=chunk, tx_chunk=chunk, start=2**32 - 5000)
            e.open(persistent=1)
            e.do("connect")
            e.event("connected")
            e.do("subscribe", "echo/#", 1, 1)
            self.assertEqual(e.event("answer"), ["1", "1"])
            e.do("read", 300)
            sent = self.exchange(e, 300, chunk)
            e.do("close")
            e.event("closed")
            broker.join(LIMIT)
            self.assertIsNone(broker.failed)
            self.assertEqual(broker.got, sent)

    def test_unreliable(self):
        """Connections that break at any point: every message with QoS 1 arrives, in both directions"""
        broker = Broker(self.listener, random.Random(1))
        e = self.engine(rx=2048, tx=1024)
        e.open(persistent=1)
        broker.filters["echo/#"] = 1
        e.do("connect")
        e.do("read", 1000000)
        sent = self.some_messages(300, 2)
        missing, rest = dict(sent), deque(sent)
        end = time.monotonic() + LIMIT
        while missing and time.monotonic() < end:
            waits = e.status()[3]
            if rest and waits + 4 + len(rest[0][0]) + len(rest[0][1]) <= 1024:  # a command that waits blocks the next
                e.publish(*rest.popleft(), 1)
            for event in list(e.events):
                e.events.remove(event)
                if event[0] == "message":
                    topic, data = event[1], bytes.fromhex(event[3][:-1])
                    self.assertEqual(data, dict(sent)[topic])
                    missing.pop(topic, None)
                else:
                    self.assertIn(event, (["failed", str(CUT)], ["connected", "1"]))
                    if event[0] == "failed":
                        e.do("connect")
        self.assertIsNone(broker.failed)
        self.assertFalse(missing)
        self.assertEqual(set(broker.got), set(sent))
        self.assertGreater(broker.connections, 3)

    @unittest.skipUnless(shutil.which("mosquitto"), "mosquitto is not in PATH")
    def test_mosquitto(self):
        with socket.create_server(("127.0.0.1", 0)) as s:
            port = s.getsockname()[1]
        config = Path(folder.name) / "mosquitto.conf"
        config.write_text(f"listener {port} 127.0.0.1\nallow_anonymous true\n")
        broker = subprocess.Popen(["mosquitto", "-c", config], stderr=subprocess.DEVNULL)
        self.addCleanup(broker.wait)
        self.addCleanup(broker.terminate)
        end = time.monotonic() + LIMIT
        while not listens(port):
            self.assertLess(time.monotonic(), end)
            time.sleep(0.05)
        e = Engine(port, rx=8192, tx=4096)
        self.addCleanup(e.end)
        e.open()
        e.do("connect")
        e.event("connected")
        e.do("subscribe", "echo/#", 1, 1)
        self.assertEqual(e.event("answer"), ["1", "1"])
        e.do("read", 300)
        self.exchange(e, 300, 3)
        e.do("close")
        e.event("closed")


class Client:
    """tests/mqtt/program.c: one call after the other"""

    def __init__(self, port, slow=0):
        env = {**os.environ, "SLOW": str(slow)} if slow else None
        self.port = port
        self.p = subprocess.Popen([folder.name + "/client"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env)

    def begin(self, *words):
        self.p.stdin.write(" ".join(map(str, words)) + "\n")
        self.p.stdin.flush()

    def finish(self):
        """The result, or the error"""
        first, *message = self.p.stdout.readline().rstrip("\n").split("\t")
        number, why = first.split(" ", 1)
        if message:
            return message[0], bytes.fromhex(message[2]) if int(number) >= 0 else why
        return int(number) if int(number) >= 0 else why

    def do(self, *words):
        self.begin(*words)
        return self.finish()

    def end(self):
        self.p.stdin.close()
        code = self.p.wait(LIMIT)
        self.p.stdout.close()
        assert not code, code


def pattern(n):
    return bytes((n + i % 251) & 255 for i in range(n))


class Whole(unittest.TestCase):
    """The calls of cyw_mqtt.h, and the pings that the chip sends alone"""

    def setUp(self):
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.listener.settimeout(LIMIT)
        self.addCleanup(self.listener.close)

    def client(self, slow=0):
        c = Client(self.listener.getsockname()[1], slow)
        self.addCleanup(c.end)
        return c

    def connected(self, keep=60, persistent=0):
        c = self.client()
        c.begin("open", c.port, keep, persistent)
        peer = Peer(self.listener)
        self.addCleanup(peer.close)
        peer.accept()
        return c, c.finish(), peer

    def test_echo(self):
        for slow in 0, 100:
            broker = Broker(self.listener)
            c = self.client(slow)
            fd = c.do("open", c.port, 60, 0)
            self.assertEqual(c.do("subscribe", fd, "echo/#", 1), 1)
            sizes = [0, 1, 1000, 2500, 4080, 5] * 5
            for n in sizes:
                self.assertEqual(c.do("publish", fd, "echo/x", n, 1), 0)
                self.assertEqual(c.do("receive", fd), ("echo/x", pattern(n)))
            self.assertEqual(c.do("flush", fd), 0)
            self.assertEqual(c.do("close", fd), 0)
            c.do("busy", 300)
            broker.join(LIMIT)
            self.assertFalse(broker.is_alive() or broker.failed)
            self.assertEqual(len(broker.got), len(sizes))

    def test_pings_while_busy(self):
        c, fd, peer = self.connected(keep=1)
        c.begin("busy", 4000)
        for _ in range(4):
            self.assertEqual(peer.packet(), PINGREQ)
            peer.send(packet(0xD0))
        self.assertEqual(c.finish(), 0)
        peer.send(publish("x", b"there?"))
        self.assertEqual(c.do("receive", fd), ("x", b"there?"))

    def test_pings_with_full_ring(self):
        """Nobody reads, so the broker cannot answer. What it sends before its PINGRESP waits too"""
        c, fd, peer = self.connected(keep=1)
        count = 3000
        sender = threading.Thread(target=lambda: [peer.send(publish("x", number(i) * 450)) for i in range(count)])
        sender.start()
        c.begin("busy", 5000)
        for _ in range(5):
            self.assertEqual(peer.packet(), PINGREQ)
        self.assertEqual(c.finish(), 0)
        self.assertTrue(sender.is_alive())
        for i in range(count):
            self.assertEqual(c.do("receive", fd), ("x", number(i) * 450))
        sender.join()

    def test_dead_broker(self):
        c, fd, peer = self.connected(keep=1)
        self.assertEqual(c.do("busy", 4000), 0)
        pings = 0
        with self.assertRaises((EOFError, ConnectionError)):
            while True:
                self.assertEqual(peer.packet(), PINGREQ)
                pings += 1
        self.assertIn(pings, (2, 3))
        self.assertEqual(c.do("receive", fd), os.strerror(errno.ETIMEDOUT))
        c, fd, peer = self.connected(keep=1)
        start = time.monotonic()
        self.assertEqual(c.do("receive", fd), os.strerror(errno.ETIMEDOUT))  # the same while it waits
        self.assertAlmostEqual(time.monotonic() - start, 0.75 + REPLY_MS / 1000, delta=0.5)

    def test_silent_broker_while_sending(self):
        """Messages with QoS 0 replace our pings, but not the sign of life of the broker"""
        c, fd, peer = self.connected(keep=1)
        kinds = []
        for _ in range(10):
            self.assertEqual(c.do("publish", fd, "x", 10, 0), 0)
            c.do("busy", 100)
        for _ in range(11):
            kinds.append(peer.packet()[0])
        self.assertEqual(kinds.count(0xC0), 1)

    def test_no_ping_inside_of_a_packet(self):
        """The longest message has more than the chip takes at once. With cyw_nonblock() the rest goes out with the next call"""
        c, fd, peer = self.connected(keep=1)
        most = 4096 - 4 - 1
        self.assertEqual(c.do("publish", fd, "x", most + 1, 0), os.strerror(errno.EMSGSIZE))
        c.do("nonblock", fd, 1)
        self.assertEqual(c.do("publish", fd, "x", most, 0), 0)
        for i in range(12):  # the room grows with each look, and in the end a few bytes are missing
            c.do("flush", fd)
            if i > 5:
                c.do("busy", 800)
                peer.send(packet(0xD0))
        self.assertEqual(c.do("flush", fd), 0)
        got = [peer.packet()]
        while got[-1] == PINGREQ:
            got.append(peer.packet())
        self.assertEqual(got[-1], (0x30, b"\0\1x" + pattern(most)))

    def test_long_message_before_a_pause(self):
        """All of it goes to the chip before mqtt_publish() returns, so pings can follow"""
        c, fd, peer = self.connected(keep=1)
        self.assertEqual(c.do("publish", fd, "x", 4091, 0), 0)
        c.begin("busy", 1200)
        self.assertEqual(peer.message()[1], pattern(4091))
        self.assertEqual(peer.packet(), PINGREQ)
        peer.send(packet(0xD0))
        self.assertEqual(c.finish(), 0)

    def test_late_look(self):
        """The acknowledgement came long before the program looks"""
        c, fd, peer = self.connected()
        self.assertEqual(c.do("publish", fd, "x", 10, 1), 0)
        peer.puback(peer.message()[2])
        c.do("busy", REPLY_MS + 500)
        self.assertEqual(c.do("flush", fd), 0)

    def test_close_and_nothing_more(self):
        """The chip alone takes the rest to the broker, and answers that come do not break the connection"""
        c, fd, peer = self.connected()
        for i in range(8):
            self.assertEqual(c.do("publish", fd, "x", 300 + i, 1), 0)
        peer.send(publish("unread", bytes(3000)))
        self.assertEqual(c.do("close", fd), 0)
        c.begin("busy", 1000)
        for i in range(8):
            _, data, id, _ = peer.message()
            self.assertEqual(data, pattern(300 + i))
            with contextlib.suppress(ConnectionError):  # the PC, unlike lwIP, refuses what comes after its end
                peer.puback(id)
        self.assertEqual(peer.packet(), DISCONNECT)
        self.assertRaises((EOFError, ConnectionError), peer.packet)
        self.assertEqual(c.finish(), 0)
        self.assertEqual(c.do("receive", fd), os.strerror(errno.EBADF))

    def test_close_with_many_waiting(self):
        """More messages than may be without an acknowledgement at a time"""
        c, fd, peer = self.connected()
        for i in range(14):
            self.assertEqual(c.do("publish", fd, "x", i, 1), 0)
        self.assertEqual([peer.message()[1] for i in range(8)], [pattern(i) for i in range(8)])
        self.assertTrue(peer.silent())
        self.assertEqual(c.do("close", fd), 0)
        self.assertEqual([peer.message()[1] for i in range(8, 14)], [pattern(i) for i in range(8, 14)])
        self.assertEqual(peer.packet(), DISCONNECT)

    def test_reconnect(self):
        c, fd, peer = self.connected(persistent=1)
        for n in 20, 30:
            self.assertEqual(c.do("publish", fd, "x", n, 1), 0)
        ids = [peer.message()[2] for _ in range(2)]
        peer.puback(ids[0])
        peer.send(publish("x", b"before") + publish("x", b"half")[:-2])
        time.sleep(0.1)
        self.assertEqual(c.do("events", fd) & select.POLLIN, select.POLLIN)
        peer.close()
        self.assertEqual(c.do("receive", fd), ("x", b"before"))
        self.assertEqual(c.do("receive", fd), os.strerror(errno.ECONNRESET))
        self.assertEqual(c.do("publish", fd, "x", 1, 1), os.strerror(errno.ECONNRESET))
        for nonblock in 0, 1:
            c.do("nonblock", fd, nonblock)
            c.begin("reconnect", fd)
            peer = Peer(self.listener)
            self.addCleanup(peer.close)
            if nonblock:
                self.assertEqual(c.finish(), os.strerror(errno.EINPROGRESS))
                c.begin("busy", 200)
                c.begin("reconnect", fd)
                self.assertEqual(c.finish(), 0)
                self.assertEqual(c.finish(), os.strerror(errno.EINPROGRESS))
            peer.accept(session=True)
            if nonblock:
                time.sleep(0.1)
                c.begin("reconnect", fd)
            self.assertEqual(c.finish(), 1)
            c.do("events", fd)
            self.assertEqual(peer.message(), ("x", pattern(30), ids[1], True))
            peer.send(publish("x", b"after"))
            time.sleep(0.1)
            self.assertEqual(c.do("receive", fd), ("x", b"after"))
            peer.close()
            time.sleep(0.1)
            self.assertEqual(c.do("receive", fd), os.strerror(errno.ECONNRESET))

    def test_refused(self):
        self.listener.close()
        c = Client(self.listener_port())
        self.addCleanup(c.end)
        for _ in range(3):  # no place stays in use
            self.assertEqual(c.do("open", c.port, 60, 0), os.strerror(errno.ECONNREFUSED))

    @staticmethod
    def listener_port():
        with socket.create_server(("127.0.0.1", 0)) as s:
            return s.getsockname()[1]


if __name__ == "__main__":
    unittest.main()
