"""What a board does with frames that only look as if they came from its access point:

    python tests/virtual/air.py -- tests/virtual/stranger.py PORT

Nobody has to know a key for them: RTS and beacons are never encrypted."""
import os, pathlib, sys, time

sys.path[:0] = [str(pathlib.Path(__file__).resolve().parents[1]), str(pathlib.Path(__file__).resolve().parent)]
import net
from control import Control

TIMES = 20


def answers(air, **rts):
    """-> how many of them got a CTS, and the longest time that one of all CTS until now has asked for"""
    before = air.ask("status").get("CTS", 0)
    for _ in range(TIMES):
        air.ask("rts", **rts)
        time.sleep(0.005)
    time.sleep(0.2)
    after = air.ask("status")
    return after.get("CTS", 0) - before, after.get("CTS, longest us", 0)


def asked(air):  # a PC that is busy looks too late now and then, so not all are answered
    n, _ = answers(air, us=1000)
    net.ok("RTS of the access point", n >= TIMES / 2, "%d CTS of %d" % (n, TIMES))
    for more, hidden in (1, 0), (80, 0), (80, 1), (1000, 0), (1000, 1):
        n, _ = answers(air, us=1000, more=more, hidden=hidden)
        net.ok("with %d bytes more%s" % (more, ", encrypted" * hidden), n == 0, "%d CTS" % n)
    n, _ = answers(air, us=1000, stranger=1)
    net.ok("RTS of somebody else", n == 0, "%d CTS" % n)
    _, longest = answers(air, us=13000)  # as the longest frame that we take needs at 1 Mb/s
    net.ok("for 13 ms", 12000 < longest < 13000, "CTS for %d us" % longest)
    n, longest = answers(air, us=32767)
    net.ok("for 33 ms", n == 0, "%d CTS, for at most %d us" % (n, longest))


def main():
    d = net.Board(sys.argv[1], "~/.cyw43-test-wifi")
    air = Control(os.environ["CYW_AIR"])
    air.ask("ping", to=d.ip)  # now the addresses are known
    asked(air)
    net.ok("still there", air.ask("ping", to=d.ip, limit_s=3)["ms"] is not None)
    d.end()
    sys.exit(net.bad > 0)


if __name__ == "__main__":
    main()
