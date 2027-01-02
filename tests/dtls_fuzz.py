"""Random datagrams, records and messages for the DTLS 1.3 client, led by the coverage: python tests/dtls_fuzz.py [seconds [folder]]
Starts from good handshakes. What it finds interesting stays in the folder, for the next time. Needs what hs_fuzz.py needs."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile

from dtls_native import SOURCES
from hs_client import build
from hs_fuzz import step
from hs_native import AES128, AES256, CHACHA, der, load_key
from hs_server import P256, Server, message, number, vector
from tls_server import Authority

LAX, PIECES = 1, 2
MESSAGE, GOOD_FINISHED, RECORD, DATAGRAM, ROUND, START, ROOT, GOOD_ACK, TEXT = range(9)
ALERT, DATA, NEXT = 21, 23, 8


def told(fuzz, path):
    """The datagrams of the client for the steps in this file, each after 1 if the handshake was over"""
    # libFuzzer runs an input once more when it thinks that memory was lost, which the buffer of stdout looks like
    return subprocess.run([fuzz, "-detect_leaks=0", path], env={**os.environ, "DTLS_FUZZ_TELL": "1"}, capture_output=True, check=True).stdout


def hellos(fuzz, folder, steps):
    """Runs the client with these steps, and gives each ClientHello that it sent, as TLS has it"""
    path = Path(folder) / "steps"
    path.write_bytes(steps)
    out = told(fuzz, path)
    found, body = [], {}
    for line in out.decode().splitlines():
        if len(line.split()) != 2:
            continue
        d = bytes.fromhex(line.split()[1])
        while d[:1] == b"\x16":  # records without keys
            n = int.from_bytes(d[11:13], "big")
            m, d = d[13:13 + n], d[13 + n:]
            size, count, start, part = (int.from_bytes(m[a:b], "big") for a, b in ((1, 4), (4, 6), (6, 9), (9, 12)))
            body.setdefault(count, bytearray(size))[start:start + part] = m[12:]
            if start + part == size and bytes(m[:1] + number(size, 3) + body[count]) not in found:
                found.append(bytes(m[:1] + number(size, 3) + body[count]))
    return found


def handshakes(fuzz, folder, ca):
    """Good ones, as inputs for dtls_fuzz.c"""
    root = b"".join(bytes.fromhex(x) for x in ca.root().split())
    for kind, inner, suite, retry, request in (("P-256", None, AES128, False, False), ("P-384", "P-256", AES256, True, True),
                                               ("rsa2048", "rsa2048", CHACHA, False, True)):
        files = ca.server(kind, intermediate=inner)
        steps = bytes([LAX]) + step(ROOT, root) + step(START)
        s = Server(hellos(fuzz, folder, steps)[-1], load_key(files[1]), der(files[0]), suite, datagrams=True)
        if retry:
            steps += step(MESSAGE, s.retry([(43, number(s.new, 2)), (51, number(P256, 2)), (44, vector(b"cookie", 2))]))
            s.again(hellos(fuzz, folder, steps)[-1])
        steps += step(MESSAGE, s.server_hello()) + step(MESSAGE, s.encrypted_extensions())
        if request:
            steps += step(MESSAGE, s.request())
        steps += step(MESSAGE, s.certificate()) + step(ROUND, number(300, 2)) + step(MESSAGE, s.verify())
        steps += step(GOOD_FINISHED) + step(GOOD_ACK) + step(TEXT, b"text of the program") + step(RECORD, bytes([DATA, NEXT]) + b"text of the server")
        s.finished()
        if request:
            s.add(message(11, bytes(4)))
        s.add(message(20, s.mac(s.client)))
        ticket = message(4, number(7200, 4) + bytes(4) + vector(b"n", 1) + vector(bytes(200), 2) + vector(b"", 2))
        steps += step(MESSAGE, ticket) + step(ROUND, number(60, 2)) + step(MESSAGE, message(24, b"\1")) + step(GOOD_ACK)
        steps += step(RECORD, bytes([DATA, NEXT | 16]) + b"old keys") + step(RECORD, bytes([DATA, NEXT]) + b"more") + step(RECORD, bytes([DATA, NEXT - 1]) + b"more")
        steps += step(ROUND, number(1000, 2)) + step(RECORD, bytes([ALERT, NEXT, 1, 0]))
        again = steps + step(START)  # with the session
        s = Server(hellos(fuzz, folder, again)[-1], s.key, s.chain, suite, s.resumption(b"n"), datagrams=True)
        again += step(MESSAGE, s.server_hello(more=[(41, b"\0\0")])) + step(MESSAGE, s.encrypted_extensions()) + step(GOOD_FINISHED)
        again += step(GOOD_ACK) + step(RECORD, bytes([DATA, NEXT]) + b"text")
        for how in 0, LAX, LAX | PIECES:
            yield bytes([how]) + again[1:]


def main(seconds=60, keep=None):
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        fuzz = build(folder, "dtls_fuzz.c", ("chain.c", "later.c", "session.c", "certificates.c"), os.environ["FUZZ_CLANG"], more=SOURCES)
        good = folder / "good"
        good.mkdir()
        for i, data in enumerate(handshakes(fuzz, folder, Authority(folder, "root", "P-256"))):
            (good / str(i)).write_bytes(data)
            lines = told(fuzz, good / str(i)).splitlines()
            ends = sum(a[:1] == b"0" and b[:1] == b"1" for a, b in zip(lines, lines[1:]))
            assert ends == (2 if data[0] & LAX else 0), (i, ends)  # both handshakes get to their end, or none
        found = Path(keep) if keep else folder / "found"
        found.mkdir(exist_ok=True)
        r = subprocess.run([fuzz, "-max_total_time=%d" % int(seconds), "-max_len=8192", "-len_control=0", "-timeout=10", "-print_final_stats=1",
                            "-artifact_prefix=%s/" % folder, found, good], stderr=subprocess.PIPE, text=True)
        print(r.stderr[-6000:])
        for bad in folder.glob("*-*"):
            if bad.name.split("-")[0] in ("crash", "leak", "timeout", "oom"):
                print(bad.name, bad.read_bytes().hex())
        return r.returncode


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
