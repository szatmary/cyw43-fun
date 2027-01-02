"""Tests of pico/http on a PC: python tests/http_native.py. Needs a C compiler with sanitizers.

It works here on the sockets of the PC in place of those of the chip, see tests/pc/driver.c.
"""

import concurrent.futures
import contextlib
import http.client
import http.server
import os
from pathlib import Path
import random
import select
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest
import zlib

ROOT = Path(__file__).resolve().parents[1]
HTTP = ROOT / "pico/http"
PC = ROOT / "tests/pc"
INCLUDES = [f"-I{PC}", f"-I{ROOT / 'pico/sockets'}", f"-I{HTTP}"]
MS = dict(IDLE=2000, REQUEST=3000, STALL=2500, RATE=4000, LINGER=300)  # shorter than normal, but enough for a busy PC
HEAD_MAX = 2048
BIG = bytes((i * 7 + i // 251) & 255 for i in range(100000))
build = Path()


def setUpModule():
    global build
    folder = tempfile.TemporaryDirectory()
    unittest.addModuleCleanup(folder.cleanup)
    build = Path(folder.name)
    flags = "-g -O1 -Wall -Wextra -Werror -Wno-unused-parameter -Wno-sign-compare".split()
    flags += ["-fsanitize=address,undefined", "-fno-sanitize-recover=all", *INCLUDES]
    flags += [f"-DHTTP_{name}_MS={ms}" for name, ms in MS.items()]
    flags += ["-DCYW_NET_HTTP=1", "-DCYW_NET_SOCKETS=5", "-DCYW_NET_RX_BYTES=4096"]
    test = ROOT / "tests/http"
    unpack = [HTTP / "http_unpack.c", ROOT / "pico/inflate/inflate.c"]  # option CYW_NET_HTTP_GZIP
    common = [p for p in [*HTTP.glob("*.c"), *PC.glob("*.c"), ROOT / "pico/sockets/others.c", ROOT / "firmware/sockets/ping.c"] if p not in unpack]

    def make(name, file, *more):
        subprocess.run(["cc", *flags, test / file, *common, *more, "-o", build / name], check=True)

    with concurrent.futures.ThreadPoolExecutor() as pool:
        for job in [
            pool.submit(make, "program", "program.c", "-DCYW_NET_HTTP_GZIP=1", *unpack),
            pool.submit(make, "fuzz", "fuzz.c", "-DCYW_NET_HTTP_GZIP=1", *unpack),
            pool.submit(make, "plain", "program.c"),
        ]:
            job.result()


def read_all(s):
    data = b""
    while part := s.recv(65536):
        data += part
    return data


class Server(unittest.TestCase):
    slow = ""

    @classmethod
    def setUpClass(cls):
        env = {**os.environ, "SLOW": cls.slow} if cls.slow else None
        cls.errors = tempfile.TemporaryFile()
        cls.process = subprocess.Popen([build / "program", "serve"], stdout=subprocess.PIPE, stderr=cls.errors, env=env)
        cls.port = int(cls.process.stdout.readline())

    @classmethod
    def tearDownClass(cls):
        alive = cls.process.poll() is None
        cls.process.kill()
        cls.process.wait()
        cls.process.stdout.close()
        cls.errors.seek(0)
        text = cls.errors.read().decode()
        cls.errors.close()
        assert alive and not text, text

    def connect(self):
        s = socket.create_connection(("127.0.0.1", self.port), 5)
        self.addCleanup(s.close)
        return s

    def client(self):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)  # many wait in a queue
        self.addCleanup(c.close)
        return c

    def ask(self, data):
        """Everything the server sends for these bytes until it closes."""
        s = self.connect()
        s.sendall(data)
        return read_all(s)

    def until_broken(self, data):
        """Everything the server sends for these bytes until it ends or resets the connection. macOS loses a reset now and
        then, 3 of 1528 when many come fast. The server's side is gone then too, and answers more bytes with another one."""
        s, got = self.connect(), b""
        s.settimeout(1)
        with contextlib.suppress(ConnectionError):
            s.sendall(data)
            for _ in range(5):
                try:
                    while part := s.recv(65536):
                        got += part
                    return got
                except TimeoutError:
                    s.sendall(b"\r\n")
            self.fail("still open")
        return got

    def status(self, data):
        return int(self.ask(data).split(b" ")[1])

    def get(self, c, method, path, body=None, headers={}):
        c.request(method, path, body, headers)
        r = c.getresponse()
        return r.status, r.read()

    def test_keep_alive(self):
        c = self.client()
        for _ in range(5):
            self.assertEqual(self.get(c, "GET", "/hello"), (200, b"hello"))
            s = c.sock
            self.assertEqual(self.get(c, "POST", "/echo", b"abc" * 500), (200, b"abc" * 500))
            self.assertEqual(self.get(c, "GET", "/empty"), (204, b""))
            self.assertIs(c.sock, s)

    def test_big(self):
        c = self.client()
        self.assertEqual(self.get(c, "GET", "/big"), (200, BIG))
        self.assertEqual(self.get(c, "GET", "/big?chunked"), (200, BIG))

    def test_chunked_request(self):
        c = self.client()
        parts = [b"a" * n for n in (1, 15, 16, 1000, 3)]
        self.assertEqual(self.get(c, "POST", "/echo", iter(parts)), (200, b"".join(parts)))
        self.assertEqual(self.get(c, "GET", "/hello"), (200, b"hello"))

    def test_head(self):
        c = self.client()
        for path in ("/hello", "/big", "/big?chunked"):
            self.assertEqual(self.get(c, "HEAD", path), (200, b""))
        self.assertEqual(self.get(c, "GET", "/hello"), (200, b"hello"))

    def test_routes(self):
        c = self.client()
        self.assertEqual(self.get(c, "GET", "/nix")[0], 404)
        self.assertEqual(self.get(c, "GET", "/hello/")[0], 404)
        c.request("PUT", "/hello")
        r = c.getresponse()
        r.read()
        self.assertEqual((r.status, r.headers["Allow"]), (405, "GET, POST"))

    def test_methods(self):
        c = self.client()
        for method in "PUT", "PATCH", "DELETE":
            self.assertEqual(self.get(c, method, "/echo", b"abc"), (200, b"abc"))
            self.assertEqual(self.get(c, method, "/echo", iter([b"ab", b"c" * 1000])), (200, b"ab" + b"c" * 1000))
        for method in "DELETE", "OPTIONS", "PROPFIND":
            status, text = self.get(c, method, "/about/x")
            self.assertEqual((status, text.split(b"\n")[0]), (200, method.encode() + b" /about/x "))

    def test_request_as_seen(self):
        s = self.connect()
        s.sendall(b"GET /about/a%20b%2Fc?x=%20y HTTP/1.1\r\nhOST:\t h \r\nX-A:  1  2\t\r\nX-B:\r\nConnection: close\r\n\r\n")
        r = http.client.HTTPResponse(s)
        r.begin()
        self.assertEqual((r.headers["X-One"], r.headers["X-Two"]), ("1", "2"))
        self.assertEqual(r.read(), b"GET /about/a b/c x=%20y\nhOST\nh\nX-A\n1  2\nX-B\n\nConnection\nclose")
        s = self.connect()
        s.sendall(b"GET http://other:1/about/?z HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")
        r = http.client.HTTPResponse(s)
        r.begin()
        self.assertTrue(r.read().startswith(b"GET /about/ z\n"))

    def test_query(self):
        c = self.client()
        for query, answer in [
            ("v=a%20b+c", b"a b c"),
            ("u=1&v=", b""),
            ("vv=1", b"none"),
            ("v=%4", b"bad"),
            ("v=%00", b"bad"),
            ("v=" + "x" * 15, b"x" * 15),
            ("v=" + "x" * 16, b"long"),
        ]:
            self.assertEqual(self.get(c, "GET", "/query?" + query), (200, answer), query)

    def test_wrong_handlers(self):
        self.assertEqual(self.get(self.client(), "GET", "/wrong"), (200, b"refused"))
        self.assertEqual(self.get(self.client(), "GET", "/nothing")[0], 500)
        self.assertEqual(self.get(self.client(), "GET", "/much"), (200, b"hello"))
        self.assertTrue(self.until_broken(b"GET /little HTTP/1.1\r\nHost: h\r\n\r\n").endswith(b"\r\n\r\nshort"))

    def test_body_limit(self):
        self.assertEqual(self.get(self.client(), "POST", "/echo", bytes(4999)), (200, bytes(4999)))
        self.assertEqual(self.get(self.client(), "POST", "/echo", bytes(5000))[0], 413)

    def test_refused_body(self):
        """The reply arrives although nobody reads the body."""
        s = self.connect()
        s.sendall(b"POST /unread HTTP/1.1\r\nHost: h\r\nContent-Length: 1000000\r\n\r\n" + bytes(3000))
        reply = read_all(s)
        self.assertTrue(reply.startswith(b"HTTP/1.1 403 "), reply)
        self.assertIn(b"Connection: close\r\n", reply)
        self.assertTrue(reply.endswith(b"\r\n\r\nno"), reply)

    def test_malformed(self):
        for data, status in [
            (b"\x16\x03\x01\x02\x00\x01", 400),  # TLS
            (b"GET\r\n\r\n", 400),
            (b"GET /hello\r\n\r\n", 400),
            (b"GET  /hello HTTP/1.1\r\nHost: h\r\n\r\n", 400),
            (b"GET hello HTTP/1.1\r\nHost: h\r\n\r\n", 400),
            (b"GET * HTTP/1.1\r\nHost: h\r\n\r\n", 400),
            (b"GET /hello HTTP/1.1 \r\nHost: h\r\n\r\n", 400),
            (b"GET /hello http/1.1\r\nHost: h\r\n\r\n", 400),
            (b"GET /hello HTTP/2.0\r\nHost: h\r\n\r\n", 505),
            (b"GE(T /hello HTTP/1.1\r\nHost: h\r\n\r\n", 400),
            (b"GET /a%00 HTTP/1.1\r\nHost: h\r\n\r\n", 400),
            (b"GET /a%4x HTTP/1.1\r\nHost: h\r\n\r\n", 400),
            (b"GET /a#b HTTP/1.1\r\nHost: h\r\n\r\n", 400),
            (b"GET /about/../x HTTP/1.1\r\nHost: h\r\n\r\n", 400),
            (b"GET /about/%2e%2E%2fx HTTP/1.1\r\nHost: h\r\n\r\n", 400),
            (b"GET /about/. HTTP/1.1\r\nHost: h\r\n\r\n", 400),
            (b"GET /hello HTTP/1.1\r\n\r\n", 400),  # no Host
            (b"GET /hello HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", 400),
            (b"GET /hello HTTP/1.1\r\nHost: h\r\nX : 1\r\n\r\n", 400),
            (b"GET /hello HTTP/1.1\r\nHost: h\r\n X: 1\r\n\r\n", 400),
            (b"GET /hello HTTP/1.1\r\nHost: h\r\nX: 1\r\n 2\r\n\r\n", 400),  # folded
            (b"GET /hello HTTP/1.1\r\nHost: h\r\nX\r\n\r\n", 400),
            (b"GET /hello HTTP/1.1\r\nHost: h\r\n: 1\r\n\r\n", 400),
            (b"GET /hello HTTP/1.1\r\nHost: h\r\nX: a\0b\r\n\r\n", 400),
            (b"GET /hello HTTP/1.1\r\nHost: h\r\nX: a\rb\r\n\r\n", 400),
            (b"GET /hello HTTP/1.1\nHost: h\n\n", 400),
            (b"GET /hello HTTP/1.1\r\nHost: h\r\nExpect: tea\r\n\r\n", 417),
        ]:
            with self.subTest(data):
                self.assertEqual(self.status(data), status)

    def test_smuggling(self):
        """Where two servers could see different ends of the body."""
        chunks = b"5\r\nhello\r\n0\r\n\r\n"
        for headers, body, status in [
            (b"Content-Length: 5\r\nTransfer-Encoding: chunked", chunks, 400),
            (b"Transfer-Encoding: chunked\r\nContent-Length: 5", chunks, 400),
            (b"Content-Length: 5\r\nContent-Length: 5", b"hello", 400),
            (b"Content-Length: 5\r\ncontent-length: 6", b"hello", 400),
            (b"Content-Length: 5, 5", b"hello", 400),
            (b"Content-Length: +5", b"hello", 400),
            (b"Content-Length: -5", b"hello", 400),
            (b"Content-Length: 0x5", b"hello", 400),
            (b"Content-Length: 5 5", b"hello", 400),
            (b"Content-Length:", b"hello", 400),
            (b"Content-Length: 2147483648", b"hello", 413),
            (b"Content-Length: 18446744073709551621", b"hello", 413),
            (b"Transfer-Encoding: gzip, chunked", chunks, 501),
            (b"Transfer-Encoding: chunked, chunked", chunks, 501),
            (b"Transfer-Encoding: xchunked", chunks, 501),
            (b"Transfer-Encoding: chunked x", chunks, 501),
            (b"Transfer-Encoding: identity", b"hello", 501),
            (b"Transfer-Encoding:", b"hello", 501),
            (b"Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked", chunks, 400),
            (b"Transfer-Encoding: chunked", b"5\nhello\r\n0\r\n\r\n", 400),
            (b"Transfer-Encoding: chunked", b"5 \r\nhello\r\n0\r\n\r\n", 400),
            (b"Transfer-Encoding: chunked", b"-5\r\nhello\r\n0\r\n\r\n", 400),
            (b"Transfer-Encoding: chunked", b"\r\nhello\r\n0\r\n\r\n", 400),
            (b"Transfer-Encoding: chunked", b"5\r\nhelloo\r\n0\r\n\r\n", 400),
            (b"Transfer-Encoding: chunked", b"5;a\nb\r\nhello\r\n0\r\n\r\n", 400),
            (b"Transfer-Encoding: chunked", b"100000005\r\nhello\r\n0\r\n\r\n", 413),
            (b"Transfer-Encoding: chunked", b"5;" + b"x" * 600 + b"\r\nhello\r\n0\r\n\r\n", 400),
            (b"Transfer-Encoding: chunked", b"0\r\nA: 1\r\nB: " + b"x" * 600 + b"\r\n\r\n", 400),
        ]:
            with self.subTest(headers=headers, body=body[:30]):
                reply = self.ask(b"POST /echo HTTP/1.1\r\nHost: h\r\n" + headers + b"\r\n\r\n" + body)
                self.assertEqual(int(reply.split(b" ")[1]), status)
                self.assertEqual(reply.count(b"HTTP/1.1"), 1)
        self.assertEqual(self.status(b"POST /echo HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n" + chunks), 400)

    def test_head_limit(self):
        start = b"GET /hello HTTP/1.1\r\nHost: h\r\nConnection: close\r\nX: "
        fits = start + b"x" * (HEAD_MAX - len(start) - 4) + b"\r\n\r\n"
        self.assertEqual(self.status(fits), 200)
        self.assertEqual(self.status(fits[:-4] + b"x\r\n\r\n"), 431)
        self.assertEqual(self.status(b"GET /" + b"x" * HEAD_MAX + b" HTTP/1.1\r\n\r\n"), 414)

    def test_pipelining(self):
        one = b"GET /hello HTTP/1.1\r\nHost: h\r\n\r\n"
        two = b"POST /echo HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
        last = b"GET /nix HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n"
        reply = self.ask((one + two) * 20 + b"\r\n" + last + one)
        self.assertEqual((reply.count(b"hello"), reply.count(b"abc"), reply.count(b" 404 ")), (20, 20, 1))
        self.assertEqual(reply.count(b"HTTP/1.1"), 41)  # nothing after "close"

    def test_old_version(self):
        reply = self.ask(b"GET /big?chunked HTTP/1.0\r\n\r\n")
        self.assertNotIn(b"Transfer-Encoding", reply)
        self.assertEqual(reply.split(b"\r\n\r\n", 1)[1], BIG)

    def test_expect(self):
        s = self.connect()
        s.sendall(b"POST /echo HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n")
        interim = b"HTTP/1.1 100 Continue\r\n\r\n"
        got = b""
        while len(got) < len(interim):
            got += s.recv(len(interim) - len(got))
        self.assertEqual(got, interim)
        s.sendall(b"abc")
        self.assertTrue(read_all(s).endswith(b"\r\n\r\nabc"))

    def test_half_closed(self):
        s = self.connect()
        s.sendall(b"GET /hello HTTP/1.1\r\nHost: h\r\n\r\n")
        s.shutdown(socket.SHUT_WR)
        self.assertTrue(read_all(s).endswith(b"hello"))

    def test_byte_by_byte(self):
        s = self.connect()
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        for b in b"POST /echo HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n" \
                 b"3;x\r\nabc\r\n0\r\nT: 1\r\n\r\n":
            s.sendall(bytes([b]))
            time.sleep(0.002)
        self.assertTrue(read_all(s).endswith(b"\r\n\r\nabc"))

    def test_slow_reader(self):
        s = socket.socket()
        self.addCleanup(s.close)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        s.connect(("127.0.0.1", self.port))
        s.sendall(b"GET /big HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")
        data = b""
        while part := s.recv(5000):
            data += part
            time.sleep(0.01)
        self.assertEqual(data.split(b"\r\n\r\n", 1)[1], BIG)

    def timed(self, s, low, high):
        start = time.monotonic()
        data = read_all(s)
        took = (time.monotonic() - start) * 1000
        self.assertTrue(low - 50 <= took <= high + 400, took)
        return data

    def test_time_limits(self):
        quiet, head = self.connect(), self.connect()
        head.sendall(b"GET / HT")
        self.assertIn(b" 408 ", self.timed(head, MS["REQUEST"], MS["REQUEST"] + MS["LINGER"]))
        self.assertEqual(read_all(quiet), b"")
        body = self.connect()
        body.sendall(b"POST /echo HTTP/1.1\r\nHost: h\r\nContent-Length: 9\r\n\r\nabc")
        self.assertIn(b" 408 ", self.timed(body, MS["STALL"], MS["STALL"] + MS["LINGER"]))

    def test_slow_bodies(self):
        """Each period needs HTTP_RATE_BYTES or the rest of the body, so a few bytes now and then are not enough"""
        head = b"POST /echo HTTP/1.1\r\nHost: h\r\nConnection: close\r\nContent-Length: %d\r\n\r\n"
        drip, honest = self.connect(), self.connect()
        drip.sendall(head % 1000)
        honest.sendall(head % 4800)
        start, dripped, sent = time.monotonic(), None, 0
        while sent < 4800:  # 800 bytes/s, so two periods, the second with less than it would need
            honest.sendall(bytes(160))
            sent += 160
            if not dripped:
                with contextlib.suppress(OSError):
                    drip.sendall(b"x")
                if select.select([drip], [], [], 0)[0]:
                    dripped = time.monotonic() - start, drip.recv(1000)
            time.sleep(0.2)
        self.assertTrue(read_all(honest).endswith(b"\r\n\r\n" + bytes(4800)))
        self.assertIn(b" 408 ", dripped[1])
        self.assertTrue(MS["RATE"] - 50 <= dripped[0] * 1000 <= MS["RATE"] + 700, dripped)

    def test_busy_server(self):
        """While the program makes no calls the time of its clients does not run. Afterwards it does"""
        busy = MS["REQUEST"] / 1000 + 1
        p = subprocess.Popen([build / "program", "serve", str(int(busy * 1000))], stdout=subprocess.PIPE)
        self.addCleanup(p.stdout.close)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        port = int(p.stdout.readline())

        def connect(data):
            s = socket.create_connection(("127.0.0.1", port), 10)
            self.addCleanup(s.close)
            s.sendall(data)
            return s

        end = b"Host: h\r\nConnection: close\r\n\r\n"
        good, slow = connect(b"GET /hello HT"), connect(b"GET /hello HT")
        self.assertIn(b" 200 ", read_all(connect(b"GET /hello HTTP/1.1\r\n" + end)))
        time.sleep(busy + 0.3)
        good.sendall(b"TP/1.1\r\n" + end)
        self.assertIn(b" 200 ", read_all(good))
        start, answer = time.monotonic(), read_all(slow)
        self.assertIn(b" 408 ", answer)
        self.assertLess(time.monotonic() - start, 3 * busy)

    def test_dripping_head(self):
        """Progress does not extend the time for the head."""
        s, start = self.connect(), time.monotonic()
        with contextlib.suppress(BrokenPipeError, ConnectionResetError):
            s.sendall(b"GET / HTTP/1.1\r\n")
            while time.monotonic() - start < 2 * MS["REQUEST"] / 1000 and not select.select([s], [], [], 0.1)[0]:
                s.sendall(b"X: y\r\n")
        self.assertLess(time.monotonic() - start, MS["REQUEST"] / 1000 + 0.5)
        self.assertIn(b" 408 ", s.recv(1000))

    def test_dripping_empty_lines(self):
        """Nor do empty lines before a request."""
        s, start, limit = self.connect(), time.monotonic(), (MS["IDLE"] + MS["REQUEST"]) / 1000
        with contextlib.suppress(BrokenPipeError, ConnectionResetError):
            while time.monotonic() - start < 2 * limit and not select.select([s], [], [], 0.1)[0]:
                s.sendall(b"\r")
                time.sleep(0.1)
                s.sendall(b"\n")
        self.assertLess(time.monotonic() - start, limit)

    def test_more_clients_than_places(self):
        waiting = [self.connect() for _ in range(6)]  # open, but ask nothing
        self.assertEqual(self.get(self.client(), "GET", "/hello"), (200, b"hello"))
        with concurrent.futures.ThreadPoolExecutor(12) as pool:
            jobs = [pool.submit(lambda: self.get(self.client(), "GET", "/big")) for _ in range(24)]
            self.assertEqual({j.result() for j in jobs}, {(200, BIG)})
        for s in waiting:
            s.close()

    def test_broken_clients(self):
        for data in (b"", b"GET", b"GET /big HTTP/1.1\r\nHost: h\r\n\r\n", b"POST /echo HTTP/1.1\r\nHost: h\r\nContent-Length: 9\r\n\r\na"):
            for reset in (False, True):
                s = self.connect()
                s.sendall(data)
                if reset:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                time.sleep(0.02)
                s.close()
        self.assertEqual(self.get(self.client(), "GET", "/hello"), (200, b"hello"))


class ServerInSmallPieces(Server):
    """The same, and TCP takes and gives only 1 to 7 bytes at a time."""

    slow = "7"


class Client(unittest.TestCase):
    def run_client(self, *args, data=b"", slow="", window=0, program="program"):
        env = {**os.environ, **({"SLOW": slow} if slow else {}), **({"WINDOW": str(window)} if window else {})}
        r = subprocess.run([build / program, *map(str, args)], input=data, capture_output=True, timeout=20, env=env)
        self.assertNotIn(b"Sanitizer", r.stderr)
        return r.stdout, r.stderr.decode()

    @contextlib.contextmanager
    def peer(self, *parts, pause=0.0, reset=False):
        """A server for one connection that sends these parts whatever comes. Gives its port and what came."""
        listener = socket.create_server(("127.0.0.1", 0))
        got = [b""]

        def serve():
            s, _ = listener.accept()
            with s:
                while b"\r\n\r\n" not in got[0] and (part := s.recv(65536)):
                    got[0] += part
                with contextlib.suppress(OSError):
                    for part in parts:
                        s.sendall(part)
                        time.sleep(pause)
                    if reset:
                        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))

        thread = threading.Thread(target=serve)
        thread.start()
        try:
            yield listener.getsockname()[1], got
        finally:
            thread.join(10)
            listener.close()

    def get(self, *parts, size=100, **kw):
        with self.peer(*parts, **kw) as (port, _):
            return self.run_client("get", f"http://127.0.0.1:{port}/", size)

    def test_python_server(self):
        received = []

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_):
                pass

            def answer(self):
                if self.headers["Transfer-Encoding"]:
                    body = b""
                    while n := int(self.rfile.readline(), 16):
                        body += self.rfile.read(n)
                        self.rfile.readline()
                else:
                    body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                received.append((self.command, self.path, self.headers, body))
                self.send_response(200)
                self.send_header("Content-Length", str(len(BIG)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(BIG)

            do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = answer

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        port = server.server_port
        text = BIG[:20000]
        for slow in ("", "100"):
            for method, path, headers, length, data in [
                ("GET", "/a?b=c", "X-A: 1\r\nX-B: 2\r\n", 0, b""),
                ("HEAD", "/", "", 0, b""),
                ("POST", "/", "Content-Type: x/y\r\n", len(text), text),
                ("PUT", "/", "", -1, text),
                ("PATCH", "/", "", 5, b"patch"),
                ("DELETE", "/a", "", 0, b""),
                ("OPTIONS", "/a", "", 0, b""),
            ]:
                url = f"http://localhost:{port}{path if path != '/' else ''}#part"
                out, err = self.run_client("fetch", method, url, headers, length, data=data, slow=slow)
                self.assertEqual(err, "")
                head, body = out.split(b"\n\n", 1)
                self.assertTrue(head.startswith(b"200 100000\nServer\n"), head)
                self.assertEqual(body, b"" if method == "HEAD" else BIG)
                got = received.pop()
                self.assertEqual((got[0], got[1], got[3]), (method, path, data))
                self.assertEqual(got[2]["Host"], f"localhost:{port}")
                self.assertEqual((got[2]["X-A"], got[2]["X-B"]), ("1", "2") if "X-A" in headers else (None, None))

    def test_ends_of_body(self):
        for parts, text in [
            ((b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello, more",), b"200 hello"),
            ((b"HTTP/1.1 200 OK\r\n\r\nhello",), b"200 hello"),
            ((b"HTTP/1.0 404\r\n\r\nhello",), b"404 hello"),
            ((b"HTTP/1.1 204 No\r\nContent-Length: 5\r\n\r\nhello",), b"204 "),
            ((b"HTTP/1.1 200 OK\r\nTransfer-Encoding: CHUNKED\r\n\r\n00005;x\r\nhello\r\n0\r\nA: b\r\n\r\n",), b"200 hello"),
            ((b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 X\r\nLink: y\r\n\r\nHTTP/1.1 200 OK\r\n\r\nhello",), b"200 hello"),
            ([bytes([b]) for b in b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"], b"200 hello"),
        ]:
            with self.subTest(parts):
                self.assertEqual(self.get(*parts, pause=0.002), (text, ""))

    def test_errors(self):
        ok = b"HTTP/1.1 200 OK\r\n"
        for parts, error in [
            ((), "reset"),
            ((b"HTTP/1.1 200",), "reset"),
            ((ok + b"Content-Length: 9\r\n\r\nhello",), "reset"),
            ((ok + b"Transfer-Encoding: chunked\r\n\r\n5\r\nhello",), "reset"),
            ((b"SSH-2.0-OpenSSH\r\n",), "Protocol error"),
            ((b"HTTP/2 200 OK\r\n\r\n",), "Protocol error"),
            ((b"HTTP/1.1 99 OK\r\n\r\n",), "Protocol error"),
            ((b"HTTP/1.1 2000 OK\r\n\r\n",), "Protocol error"),
            ((b"HTTP/1.1 101 Switching\r\n\r\n",), "Protocol error"),
            ((b"HTTP/1.1 100 Continue\r\n\r\n" * 20,), "Protocol error"),
            ((ok + b"Content-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",), "Protocol error"),
            ((ok + b"Content-Length: 5\r\nContent-Length: 6\r\n\r\nhello",), "Protocol error"),
            ((ok + b"Transfer-Encoding: gzip\r\n\r\nx",), "Protocol error"),
            ((ok + b"Transfer-Encoding: chunked\r\n\r\nx",), "Protocol error"),
            ((ok + b"Content-Length: 99999999999\r\n\r\nx",), "too long"),
            ((ok + b"X: " + b"x" * HEAD_MAX,), "too long"),
            ((ok + b"Content-Length: 100\r\n\r\n" + bytes(100),), "too long"),  # for the buffer
        ]:
            with self.subTest(parts):
                out, err = self.get(*parts)
                self.assertEqual(out, b"")
                self.assertIn(error, err)
        self.assertIn("reset", self.get(ok + b"\r\nhello", pause=0.1, reset=True)[1])

    def test_silence(self):
        start, stall = time.monotonic(), MS["STALL"] / 1000
        self.assertIn("timed out", self.get(b"HTTP/1.1 200 OK\r\n", pause=stall + 1)[1])
        self.assertLess(time.monotonic() - start, stall + 2)
        # Slow, but never silent for too long
        self.assertEqual(self.get(b"HTTP/1.1 200 OK\r\n\r\n", b"a", b"b", b"c", b"d", pause=0.4 * stall), (b"200 abcd", ""))

    def test_busy_client(self):
        busy = MS["STALL"] + 1000
        with self.peer(b"HTTP/1.1 200 OK\r\n", b"Content-Length: 2\r\n\r\nok", pause=busy / 1000 + 0.5) as (port, _):
            out, err = self.run_client("fetch", "GET", f"http://127.0.0.1:{port}/", "", 0, busy)
        self.assertEqual((out[:6], out[-2:], err), (b"200 2\n", b"ok", ""))

    def test_early_reply(self):
        """A server that refuses a long body without reading it all."""
        with self.peer(b"HTTP/1.1 413 No\r\nContent-Length: 0\r\n\r\n", pause=0.3) as (port, _):
            out, err = self.run_client("fetch", "POST", f"http://127.0.0.1:{port}/", "", 2000, data=bytes(2000))
        self.assertTrue(out.startswith(b"413 0\n"), (out, err))

    def fetch(self, *parts, **kw):
        """-> what the client sent, the first line of what it printed (status and length), the body, its errors"""
        with self.peer(*parts, pause=0.002) as (port, got):
            out, err = self.run_client("fetch", "GET", f"http://127.0.0.1:{port}/", kw.pop("headers", ""), 0, **kw)
        head, _, body = out.partition(b"\n\n")
        return got[0], head.split(b"\n")[0], body, err

    def test_packed(self):
        """Replies with gzip and deflate, CYW_NET_HTTP_GZIP"""
        ok, asks = b"HTTP/1.1 200 OK\r\n", b"\r\nAccept-Encoding: gzip, deflate\r\n"
        noise = random.Random(1).randbytes(50000)
        gzip = lambda data: zlib.compress(data, 9, 31)
        chunks = lambda data, n: b"".join(b"%x\r\n%s\r\n" % (len(data[i : i + n]), data[i : i + n]) for i in range(0, len(data), n))
        last = b"0\r\n\r\n"
        for plain in (BIG, noise, b"a", b""):
            for coding, body in (("gzip", gzip(plain)), ("x-gzip", gzip(plain)), ("deflate", zlib.compress(plain)), ("GZip", gzip(plain))):
                for head, parts in [
                    (b"Content-Length: %d\r\n" % len(body), [body]),
                    (b"", [body]),
                    (b"Transfer-Encoding: chunked\r\n", [chunks(body, 1000) + last]),
                    (b"Transfer-Encoding: chunked\r\n", [bytes([b]) for b in chunks(body[:300], 7)] + [chunks(body[300:], 5000) + last] if len(body) > 300 else None),
                ]:
                    if parts is None:
                        continue
                    for slow in ("", "7") if len(body) < 2000 else ("",):
                        with self.subTest((len(plain), coding, head, slow)):
                            sent, first, got, err = self.fetch(ok + b"Content-Encoding: %s\r\n" % coding.encode() + head + b"\r\n", *parts,
                                                               window=32768, slow=slow)
                            self.assertEqual((err, first, got), ("", b"200 -1", plain))
                            self.assertIn(asks, sent)
        # not packed, although it could be: the length stays
        self.assertEqual(self.fetch(ok + b"Content-Length: 5\r\nContent-Encoding: identity\r\n\r\nhello", window=32768)[1:], (b"200 5", b"hello", ""))
        self.assertEqual(self.fetch(ok + b"Content-Length: 5\r\n\r\nhello", window=32768)[1:], (b"200 5", b"hello", ""))
        # no body at all
        for reply in (b"HTTP/1.1 204 No\r\nContent-Encoding: gzip\r\n\r\n", b"HTTP/1.1 304 No\r\nContent-Encoding: gzip\r\nContent-Length: 10\r\n\r\n",
                      ok + b"Content-Encoding: gzip\r\nContent-Length: 0\r\n\r\n"):
            self.assertEqual(self.fetch(reply, window=32768)[2:], (b"", ""))

    def test_packed_nothing(self):
        """Megabytes of empty blocks give no byte and cost time: a call with a time limit returns when it is over, with EAGAIN,
        and later calls get the rest. The clock of the PC driver counts the looks at it, one each 256 packed bytes"""
        reply = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n"
        empty, count = bytes.fromhex("000000ffff"), 40000
        body = zlib.compress(b"", 9, 31)[:10] + empty * count + b"\x01\x03\x00\xfc\xffend" + struct.pack("<2I", zlib.crc32(b"end"), 3)
        self.assertEqual(zlib.decompress(body, 31), b"end")
        with self.peer(reply, body, pause=0.002) as (port, _):
            out, err = self.run_client("limited", f"http://127.0.0.1:{port}/", window=32768)
        late, _, got = out.partition(b"\n")
        self.assertEqual((err, got), ("", b"end"))
        # 10 ms are 10 looks, so a call takes 2560 packed bytes at most
        self.assertGreaterEqual(int(late), len(empty) * count // 2560)
        self.assertLess(int(late), 2000)  # and not one for each block

    def test_packed_not_asked_for(self):
        """Without a window, or with an Accept-Encoding of the program, nothing is asked for and the body is given as it came"""
        packed = zlib.compress(BIG, 9, 31)
        reply = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n" % len(packed) + packed
        for program, kw in (("program", {}), ("plain", {}), ("plain", dict(window=32768))):
            sent, first, got, err = self.fetch(reply, program=program, **kw)
            self.assertEqual((err, first, got), ("", b"200 %d" % len(packed), packed))
            self.assertNotIn(b"accept-encoding", sent.lower())
        sent, first, got, err = self.fetch(reply, window=32768, headers="accept-encoding: gzip\r\n")
        self.assertEqual((err, first, got), ("", b"200 %d" % len(packed), packed))
        self.assertEqual(sent.lower().count(b"accept-encoding"), 1)

    def test_packed_one_at_a_time(self):
        asked, page = [], BIG[:50000]

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_):
                pass

            def do_GET(self):
                packed = "gzip" in self.headers.get("Accept-Encoding", "")
                asked.append(self.headers["X"] + " packed" * packed)
                body = zlib.compress(page, 9, 31) if packed else page
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                if packed:
                    self.send_header("Content-Encoding", "gzip")
                self.end_headers()
                self.wfile.write(body)

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        out, err = self.run_client("three", f"http://127.0.0.1:{server.server_port}/", window=32768)
        self.assertEqual((err, out), ("", (b"%d\n" % len(page) + page) * 4))
        # the first of two at once has the window; after it, with no window, nobody; with it again, the next one
        self.assertEqual(sorted(asked), ["a packed", "b", "c", "d packed"])

    def test_packed_errors(self):
        ok = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n"
        noise = random.Random(2).randbytes(40000)
        far = noise[:20000] * 2 + BIG[:5000]  # with copies from 20000 bytes back
        packed, packed_far = zlib.compress(BIG, 9, 31), zlib.compress(far, 9, 31)
        sized = lambda body: ok + b"Content-Length: %d\r\n\r\n" % len(body) + body
        half = len(packed) // 2
        damaged = packed[:half] + bytes([packed[half] ^ 4]) + packed[half + 1 :]
        for what, reply, error, window in [
            ("damaged", sized(damaged), "Protocol error", 32768),
            ("a wrong checksum", sized(packed[:-5] + bytes([packed[-5] ^ 1]) + packed[-4:]), "Protocol error", 32768),
            ("too short", sized(packed[:-1]), "Protocol error", 32768),
            ("too short and chunked", ok + b"Transfer-Encoding: chunked\r\n\r\n5\r\n" + packed[:5] + b"\r\n0\r\n\r\n", "Protocol error", 32768),
            ("something after its end", sized(packed + b"x"), "Protocol error", 32768),
            ("twice", sized(packed + packed), "Protocol error", 32768),
            ("deflate without its wrapper", sized(zlib.compress(BIG, 9, -15)).replace(b"gzip", b"deflate", 1), "Protocol error", 32768),
            ("not gzip", sized(b"hello"), "Protocol error", 32768),
            ("another way", sized(packed).replace(b"gzip", b"br", 1), "Protocol error", 32768),
            ("two ways", sized(packed).replace(b"gzip", b"gzip, gzip", 1), "Protocol error", 32768),
            ("two headers", b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n" + sized(packed)[17:], "Protocol error", 32768),
            ("a window of 16 KB", sized(packed_far), "Message too long", 16384),
            ("a window of 1000 bytes", sized(packed_far), "Message too long", 1000),
            ("a window of 1 byte", sized(packed), "Message too long", 1),
        ]:
            with self.subTest(what):
                sent, first, got, err = self.fetch(reply, window=window)
                self.assertIn(error, err)
                if what != "damaged":  # there the checksum at the end tells, after bytes that are wrong
                    self.assertTrue((far if reply.endswith(packed_far) else BIG).startswith(got), len(got))
        # A smaller window is enough for what does not reach farther back
        for window, body, plain in ((32768, packed_far, far), (4096, zlib.compress(BIG, 9, 16 + 12), BIG), (300, zlib.compress(b"abc" * 9000, 9, 31), b"abc" * 9000),
                                    (1, zlib.compress(noise, 0, 31), noise)):
            self.assertEqual(self.fetch(sized(body), window=window)[1:], (b"200 -1", plain, ""))

    def test_arguments(self):
        for url, error in [
            ("https://example.com/", "not supported"),
            ("HTTPS://example.com/", "not supported"),
            ("example.com", "Invalid"),
            ("ftp://example.com/", "Invalid"),
            ("http://", "Invalid"),
            ("http://user@host/", "Invalid"),
            ("http://[::1]/", "Invalid"),
            ("http://host:0/", "Invalid"),
            ("http://host:65536/", "Invalid"),
            ("http://host:99999999999/", "Invalid"),
            ("http://host/a b", "Invalid"),
            ("http://host/a\r\nX: y", "Invalid"),
            ("http://host/" + "x" * 3000, "Invalid"),
            ("http://name.invalid/", "No such"),
        ]:
            with self.subTest(url[:40]):
                self.assertIn(error, self.run_client("get", url, 10)[1])
        for method, headers in [("GE T", ""), ("", ""), ("GET", "X: 1"), ("GET", "X\r\n"), ("GET", "X: a\nb\r\n"),
                                ("GET", "Host: x\r\n"), ("GET", "content-length: 1\r\n")]:
            with self.subTest((method, headers)):
                self.assertIn("Invalid", self.run_client("fetch", method, "http://127.0.0.1:1/", headers, 0)[1])
        self.assertIn("refused", self.run_client("get", "http://127.0.0.1:1/", 10)[1])


class Engine(unittest.TestCase):
    def test_random(self):
        def fuzz(seed):
            return subprocess.run([build / "fuzz", str(seed), "200000"], capture_output=True, text=True, timeout=100)

        with concurrent.futures.ThreadPoolExecutor() as pool:
            for seed, r in enumerate(pool.map(fuzz, range(1, 9)), 1):
                self.assertEqual(r.stdout, "ok\n", f"seed {seed}: {r.stderr}")

    def test_chip_compiler(self):
        gcc = shutil.which("arm-none-eabi-gcc")
        if not gcc:
            self.skipTest("no arm-none-eabi-gcc")
        for cpu, files in [
            ("-mcpu=cortex-m3", ["http_in.c", "http_conn.c"]),
            ("-mcpu=cortex-m0plus", ["http_args.c", "http_helpers.c"]),
        ]:
            for f in files:
                subprocess.run([gcc, cpu, "-mthumb", "-Os", "-ffreestanding", "-Wall", "-Wextra", "-Werror", *INCLUDES,
                                "-c", str(HTTP / f), "-o", str(build / "x.o")], check=True)


if __name__ == "__main__":
    unittest.main()
