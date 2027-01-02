"""Random messages for the server's handshake of TLS 1.3, led by the coverage: python tests/hs_serve_fuzz.py [seconds [folder]]
As hs_fuzz.py for the client, and with what that needs."""

import os
import sys

from hs_client import APPLICATION, HANDSHAKE, PLAIN, build
from hs_fuzz import run, step
from hs_serve import AES128, AES256, CHACHA, P384, Client, ServeProgram
from hs_server import P256, X25519, message

NOW = 1767225600  # as in hs_serve_fuzz.c, and so are the seed, the certificate and its key
PIECES = 2
TAKE, FINISHED, LATER, START = range(4)


def handshakes(native):
    """Good ones, with a session after each, and some that end with a wrong Finished"""
    for suite, groups in (AES128, (X25519,)), (AES256, (P384, P256)), (CHACHA, (P256,)):
        p = ServeProgram(native)
        p.identity(bytes([1, 2, 3, 4, 5, 6, 7, 8]) + bytes(24), [bytes.fromhex("3003020100")])
        steps, ticket = b"", None
        for _ in range(2):
            p.start(bytes(32), NOW)
            c = Client(check=False)
            hello = {"suites": (suite,), "ticket": ticket}
            steps += step(START) + step(TAKE, c.hello(groups=groups, **hello))
            p.take(PLAIN, c.sent)
            flight = lambda: b"".join(m for level, m in p.messages if level != APPLICATION)
            if c.take(flight()) == ["retry"]:
                second = c.hello(groups=(c.group,), **hello)
                steps += step(TAKE, second)
                p.take(PLAIN, second)
                c.take(flight())
            if ticket is None:
                yield bytes([0]) + steps + step(TAKE, message(20, bytes(c.size)))
            assert p.take(HANDSHAKE, c.finished()).done and p.state.resumed == (ticket is not None)
            ticket = c.tickets(p.messages[0][1])[0]
            steps += step(FINISHED) + step(LATER, message(24, b"\1"))
        p.close()
        for how in 0, PIECES:
            yield bytes([how]) + steps


def inputs(folder):
    native = build(folder, "hs_serve_native.c")
    return build(folder, "hs_serve_fuzz.c", ("server.c",), os.environ["FUZZ_CLANG"]), handshakes(native)


if __name__ == "__main__":
    sys.exit(run(inputs, *sys.argv[1:]))
