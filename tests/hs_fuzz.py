"""Random messages for the handshake of TLS 1.3, led by the coverage: python tests/hs_fuzz.py [seconds [folder]]
Starts from good handshakes. What it finds interesting stays in the folder, for the next time. Needs openssl, BEARSSL_PATH,
MICRO_ECC_PATH, the Python package cryptography, and in FUZZ_CLANG a clang with libFuzzer. That of Apple has none."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile

from hs_client import HANDSHAKE, PLAIN, Program, build
from hs_native import AES128, AES256, CHACHA, der, load_key
from hs_server import P256, Server, message, number, vector
from tls_server import NAME, Authority

NOW = 1767225600  # as in hs_fuzz.c, and so are the seed and the setup
LAX, PIECES = 1, 2
TAKE, FINISHED, LATER, START, ROOT = range(5)


def step(kind, data=b""):
    return bytes([kind]) + len(data).to_bytes(2, "little") + data


def handshakes(native, ca):
    """Good ones, as inputs for hs_fuzz.c, and some that end with a wrong Finished"""
    root = b"".join(bytes.fromhex(x) for x in ca.root().split())
    for kind, inner, suite, retry, request in (("P-256", None, AES128, False, False), ("P-384", "P-256", AES256, True, True),
                                               ("rsa2048", "rsa2048", CHACHA, False, True)):
        files = ca.server(kind, intermediate=inner)
        p = Program(native)
        p.root(root[:32], root[32:])
        start = lambda: p.start(NAME, seed=bytes(32), now=NOW, record_max=1024)
        s = Server(start(), load_key(files[1]), der(files[0]), suite)
        steps = step(ROOT, root)

        def take(level, data):
            p.take(level, data)
            assert not p.state.alert, p.state
            return step(TAKE, data)

        if retry:
            steps += take(PLAIN, s.retry([(43, b"\3\4"), (51, number(P256, 2)), (44, vector(b"cookie", 2))]))
            s.again(p.messages[0][1])
        steps += take(PLAIN, s.server_hello()) + take(HANDSHAKE, s.encrypted_extensions([(28, number(1024, 2))]))
        if request:
            steps += take(HANDSHAKE, s.request())
        steps += take(HANDSHAKE, s.certificate()) + take(HANDSHAKE, s.verify())
        yield bytes([LAX]) + steps + step(TAKE, message(20, bytes(s.size)))
        steps += step(FINISHED)
        p.take(HANDSHAKE, s.finished())
        assert p.state.done
        for _, sent in p.messages:
            s.add(sent)
        ticket = message(4, number(7200, 4) + bytes(4) + vector(b"n", 1) + vector(bytes(512), 2) + vector(number(99, 2) + vector(bytes(110), 2), 2))
        assert len(ticket) == 4 + 640  # the longest that is kept
        p.later(ticket, now=NOW)
        steps += step(LATER, ticket) + step(LATER, message(24, b"\1")) + step(START)
        s = Server(start(), s.key, s.chain, suite, s.resumption(b"n"))
        steps += take(PLAIN, s.server_hello(more=[(41, b"\0\0")])) + take(HANDSHAKE, s.encrypted_extensions()) + step(FINISHED)
        p.take(HANDSHAKE, s.finished())
        assert p.state.done and p.state.resumed
        again = Server(start(), s.key, s.chain, suite)  # a server that does not go on with it
        steps += step(START) + take(PLAIN, again.server_hello()) + take(HANDSHAKE, again.encrypted_extensions()) + take(HANDSHAKE, again.certificate())
        steps += take(HANDSHAKE, again.verify()) + step(FINISHED)
        p.close()
        for how in 0, LAX, LAX | PIECES:
            yield bytes([how]) + steps


def client_inputs(folder):
    """The program for libFuzzer, and inputs to start from"""
    native, fuzz = build(folder), build(folder, "hs_fuzz.c", ("certificates.c", "chain.c", "later.c", "session.c"), os.environ["FUZZ_CLANG"])
    return fuzz, handshakes(native, Authority(folder, "root", "P-256"))


def run(inputs, seconds=60, keep=None):
    """inputs(folder): as client_inputs()"""
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        fuzz, handshakes = inputs(folder)
        good = folder / "good"
        good.mkdir()
        for i, data in enumerate(handshakes):
            (good / str(i)).write_bytes(data)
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
    sys.exit(run(client_inputs, *sys.argv[1:]))
