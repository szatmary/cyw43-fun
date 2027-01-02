"""The client of firmware/tls/hs as a process on this PC, and records of TLS 1.3 for it. For hs_native.py"""

import concurrent.futures
import os
from pathlib import Path
import socket
import struct
import subprocess
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

ROOT = Path(__file__).resolve().parents[1]
PLAIN, HANDSHAKE, APPLICATION = range(3)  # levels
FINE, PROTOCOL, DAMAGED, NAME, DATE, TRUST, RANDOM = range(7)  # hs_error_t
CHANGE_CIPHER_SPEC, ALERT, MESSAGES, DATA = 20, 21, 22, 23  # records


def build(folder, main="hs_native.c", without=(), fuzz=None, more=()):
    """Returns the program. without: files of ours that main includes itself. more: other files of firmware/tls. fuzz: a clang with libFuzzer, which
    watches BearSSL too, but not the curves: they have no branches worth it, and take most of the time"""
    program = Path(folder) / Path(main).stem
    objects, bear, ecc, tls = program.with_suffix(".o"), Path(os.environ["BEARSSL_PATH"]), os.environ["MICRO_ECC_PATH"], ROOT / "firmware/tls"
    objects.mkdir()
    flags = ["-g", "-O2" if fuzz else "-O1", "-DBR_USE_UNIX_TIME=0", "-DBR_USE_URANDOM=0", f"-I{bear}/inc", f"-I{bear}/src", f"-I{ecc}", f"-I{tls}",
             f"-I{tls}/hs", f"-I{ROOT}/firmware/crypto"]
    ours = ["-std=gnu11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-Wno-unused-function", "-Wno-sign-compare",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=all"]
    theirs = ["-fsanitize=address,fuzzer-no-link"] if fuzz else []
    if fuzz:
        ours.append("-fsanitize=fuzzer-no-link")
    # What the ROM of the chip does is BearSSL's here
    library = [(f, theirs) for f in (bear / "src").rglob("*.c") if f.name != "sysrng.c"]
    jobs = [(ROOT / "firmware/crypto" / f, []) for f in ("ecc.c", "monocypher.c", "monocypher-ed25519.c")]
    jobs += [(f, ours) for f in (tls / "certificates.c", tls / "key.c", tls / "rsa.c", ROOT / "firmware/crypto/hash.c",
                                 ROOT / "firmware/crypto/sha256.c", ROOT / "tests/sha256_blocks.c", ROOT / "tests" / main)]
    jobs += [(f, ours) for f in (*(tls / "hs").glob("*.c"), *(tls / f for f in more))]
    jobs = [j for j in jobs if j[0].name not in without]

    def compile(job):
        source, more = job
        to = objects / (source.stem + ".o")
        subprocess.run([fuzz or "cc", *flags, *more, "-c", source, "-o", to], check=True)
        return to

    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        bear_objects, our_objects = list(pool.map(compile, library)), list(pool.map(compile, jobs))
    subprocess.run(["ar", "rcs", objects / "bear.a", *bear_objects], check=True)  # only what is needed of it: not its handshake
    subprocess.run([fuzz or "cc", "-fsanitize=address,undefined" + (",fuzzer" if fuzz else ""), *our_objects, objects / "bear.a",
                    "-o", program], check=True)
    return program


class State:
    def __init__(s, alert, error, done, inside, data):
        s.alert, s.error, s.done, s.inside = alert, error, bool(done), bool(inside)
        s.suite, s.record_max, s.resumed = struct.unpack("3I", data)

    def __repr__(s):
        return "alert %d, error %d, done %d" % (s.alert, s.error, s.done)


class Program:
    """Jobs for the process, and its events"""

    def __init__(p, path):
        p.p = subprocess.Popen([path], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        p.messages, p.secrets, p.state, p.decisions = [], [], None, []

    def close(p):
        p.p.stdin.close()
        code = p.p.wait(10)
        p.p.stdout.close()
        return code

    def do(p, what, data=b"", a=0, b=0, c=0, d=0):
        p.p.stdin.write(struct.pack("6I", what, len(data), a, b, c, d) + data)
        p.p.stdin.flush()
        p.messages, p.secrets, p.order = [], [], []
        while True:
            head = p.p.stdout.read(24)
            assert head, "the program has stopped"
            kind, n, a, b, c, d = struct.unpack("6I", head)
            data = p.p.stdout.read(n)
            if kind == 1:
                p.messages.append((a, data))
                p.order.append(("message", a, data))
            elif kind == 2:
                size = 48 if c == 0x1302 else 32
                p.secrets.append((a, b, c, data[:size]))
                p.order.append(("secret", a, b, c, data))
            elif kind == 5:
                p.decisions.append((a, data.hex()))
            elif kind == 4:
                p.numbers = [data[i:i + 48] for i in range(0, n, 48)]
            else:
                p.state = State(a, b, c, d, data)
                return p.state

    def root(p, name, key):
        """One more that is trusted. name: the hash of its name"""
        p.do(1, name + key)

    def start(p, name, seed=None, now=None, session_id=True, record_max=0, port=443, pin=None):
        """Returns the ClientHello. pin: the program decides, and allows only the key with this hash"""
        p.decisions = []
        if pin:
            p.do(6, bytes.fromhex(pin))
        p.do(2, (seed or os.urandom(32)) + name.encode(), int(now or time.time()), session_id | (pin is not None) << 1, record_max, port)
        return p.messages[0][1] if p.messages else None

    def take(p, level, data, cut=1 << 20):
        return p.do(3, data, 0, level, cut)

    def later(p, data, cut=1 << 20, now=None):
        return p.do(4, data, int(now or time.time()), 0, cut)

    def schedule(p, suite, shared, messages, before_retry, hello_ends, finished_begins):
        p.do(5, shared + messages, suite, before_retry, hello_ends, finished_begins)
        return p.numbers


class Keys:
    """Of one direction"""

    def __init__(k, suite, data):
        key, k.iv = data[48:48 + (16 if suite == 0x1301 else 32)], data[80:92]
        k.cipher, k.number = (ChaCha20Poly1305 if suite == 0x1303 else AESGCM)(key), 0

    def nonce(k):
        k.number += 1
        return bytes(a ^ b for a, b in zip(k.iv, (k.number - 1).to_bytes(12, "big")))


class Ended(Exception):
    """By an alert of the server, or without one (None)"""


class Connection:
    """A client with records: program and a server at a port of this PC or elsewhere. cut: pieces that the handshake gets"""

    def __init__(c, program, port, name, host="127.0.0.1", cut=1 << 20, **start):
        c.p, c.cut, c.ours, c.theirs, c.text, c.ended = program, cut, None, None, b"", False
        c.flights, c.longest, c.seen, c.session_id = 0, 0, [], start.get("session_id", True)
        c.s = socket.create_connection((host, port), timeout=10)
        c.s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        c.input = c.s.makefile("rb")
        c.p.start(name, **start)
        c.carry(c.p.state)

    def close(c):
        c.input.close()
        c.s.close()

    def record(c, kind, data):
        if c.ours:
            data += bytes([kind])
            head = struct.pack(">BHH", DATA, 0x0303, len(data) + 16)
            c.s.sendall(head + c.ours.cipher.encrypt(c.ours.nonce(), data, head))
        else:
            c.s.sendall(struct.pack(">BHH", kind, 0x0301 if not c.flights else 0x0303, len(data)) + data)

    def carry(c, state):
        for what, level, *rest in c.p.order:
            if what == "message":
                if level != APPLICATION:
                    if c.flights == 1 and c.session_id:
                        c.s.sendall(bytes.fromhex("140303000101"))
                    c.flights += 1
                c.record(MESSAGES, rest[0])
            elif rest[0]:
                c.ours = Keys(*rest[1:])
            else:
                c.theirs = Keys(*rest[1:])
        if state.alert:
            c.record(ALERT, bytes([2, state.alert]))
        return state

    def read(c):
        """One record. Returns the state"""
        head = c.input.read(5)
        if len(head) < 5:
            raise Ended(None)
        kind, _, n = struct.unpack(">BHH", head)
        data = c.input.read(n)
        if kind == CHANGE_CIPHER_SPEC and data == b"\1":
            return c.p.state
        if c.theirs and kind == DATA:
            data = c.theirs.cipher.decrypt(c.theirs.nonce(), data, head).rstrip(b"\0")
            c.longest = max(c.longest, len(data))
            kind, data = data[-1], data[:-1]
        if kind == ALERT:
            if data[1] == 0:
                c.ended = True
                return c.p.state
            raise Ended(data[1])
        if kind == DATA:
            assert c.p.state.done
            c.text += data
            return c.p.state
        assert kind == MESSAGES, kind
        if c.p.state.done:
            return c.carry(c.p.later(data, c.cut))
        level = HANDSHAKE if c.theirs else PLAIN
        c.seen.append((level, data))
        return c.carry(c.p.take(level, data, c.cut))

    def shake(c):
        """Until the handshake is over, one way or the other"""
        while not c.p.state.done and not c.p.state.alert:
            c.read()
        return c.p.state

    def send(c, data):
        c.record(DATA, data)

    def receive(c, n):
        while len(c.text) < n and not c.ended:
            assert not c.read().alert, c.p.state
        data, c.text = c.text[:n], c.text[n:]
        return data
