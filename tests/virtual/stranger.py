"""What a board does with frames that only look as if they came from its access point:

    python tests/virtual/air.py -- tests/virtual/stranger.py PORT

Nobody has to know a key for them: RTS and beacons are never encrypted."""
import os, pathlib, sys, time

sys.path[:0] = [str(pathlib.Path(__file__).resolve().parents[1]), str(pathlib.Path(__file__).resolve().parent)]
import net
from control import Control

TIMES = 20
# Some RTS that begin 0.1 to 0.2 ms after the board's own frame, as here after the answer to a ping, get no CTS: the board does not see
# them at all. 3 to 5 of 100 on a PC that does nothing else, up to 3 of 20 with four runs at once, none 3 ms later. Why is open, see
# "Next, from the bottom up" in docs/own-firmware.md
ENOUGH = TIMES // 2


def answers(air, d, **rts):
    """-> how many of them got a CTS, the longest time that one of all CTS until now has asked for, and about how many the board heard.

    The board sleeps 100 ms after its last packet, and hears no RTS then. So a ping comes before each: its answer shows that the board is
    awake. What the board counts as heard, good or not, is then the ping, the acknowledgement of its answer and the RTS, and a beacon or two"""
    before, counted = air.ask("status").get("CTS", 0), heard(d)
    for _ in range(TIMES):
        air.ask("ping", to=d.ip)
        air.ask("rts", **rts)
        time.sleep(0.005)
    counted = heard(d) - counted - 2 * TIMES
    time.sleep(0.2)
    after = air.ask("status")
    return after.get("CTS", 0) - before, after.get("CTS, longest us", 0), counted


def heard(d):
    radio = d.values("radio")
    return int(radio["good"]) + int(radio["bad"])


def refused(air, d, name, **rts):
    n, _, came = answers(air, d, **rts)
    net.ok(name, n == 0 and came >= ENOUGH, "%d CTS, the board heard %d frames besides the pings" % (n, came))


def asked(air, d):
    n, _, _ = answers(air, d, us=1000)
    net.ok("RTS of the access point", n >= ENOUGH, "%d CTS of %d" % (n, TIMES))
    for more, hidden in (1, 0), (80, 0), (80, 1), (1000, 0), (1000, 1):
        refused(air, d, "with %d bytes more%s" % (more, ", encrypted" * hidden), us=1000, more=more, hidden=hidden)
    refused(air, d, "RTS of somebody else", us=1000, stranger=1)
    n, longest, _ = answers(air, d, us=13000)  # as the longest frame that we take needs at 1 Mb/s
    net.ok("for 13 ms", n >= ENOUGH and 12000 < longest < 13000, "%d CTS of %d, for %d us" % (n, TIMES, longest))
    refused(air, d, "for 33 ms", us=32767)


def pings(air, d, times, every_s):
    """-> those that were answered, in ms"""
    came = []
    for _ in range(times):
        came.append(air.ask("ping", to=d.ip, limit_s=1)["ms"])
        time.sleep(every_s)
    return [ms for ms in came if ms is not None]


def asleep(air, d, name, **forged):
    """The board sleeps between the beacons, and ours are mixed with others"""
    time.sleep(1)
    air.ask("beacon", **forged)
    time.sleep(0.3)
    came = pings(air, d, 10, 0.25)
    net.ok(name, len(came) == 10, "%d of 10 pings, at most %d ms" % (len(came), max(came, default=0)))


def kept_awake(air, d):
    """What has no good proof is no traffic. It begins while the board is awake, later it would not hear it"""
    air.ask("ping", to=d.ip)
    before, began = int(d.values("radio")["off_ms"]), time.monotonic()
    while time.monotonic() < began + 3:
        air.ask("junk")
        time.sleep(0.03)
    off, ms = int(d.values("radio")["off_ms"]) - before, (time.monotonic() - began) * 1000
    net.ok("packets without encryption do not keep it awake", off > ms / 2, "receiver off for %d of %d ms" % (off, ms))


def main():
    d = net.Board(sys.argv[1], "~/.cyw43-test-wifi")
    air = Control(os.environ["CYW_AIR"])
    air.ask("ping", to=d.ip)  # now the addresses are known
    asked(air, d)
    asleep(air, d, "nothing forged", times=0, early_ms=0)
    asleep(air, d, "a beacon that says the next comes in 67 s", times=1, early_ms=0.2, interval=65535)
    asleep(air, d, "one 40 ms early", times=1, early_ms=40)
    asleep(air, d, "each time one 5 ms early", times=60, early_ms=5)
    kept_awake(air, d)
    d.end()
    sys.exit(net.bad > 0)


if __name__ == "__main__":
    main()
