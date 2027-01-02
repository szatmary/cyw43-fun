"""What a board does when all 8 places for frames to send are taken:

    python tests/virtual/air.py -- tests/virtual/full_queue.py PORT

Many pings come at once while the access point misses half of what the board sends, so that its frames wait. Nobody repeats the answer
to a ping, so it waits for a place, in memory that is not promised to a window (firmware/ip/ip.c). With the usual sizes and without
connections there is room for 9 of them. And whatever does not go out must be counted: as no_send without a place, as lost if nobody
acknowledged it."""
import os, pathlib, sys

sys.path[:0] = [str(pathlib.Path(__file__).resolve().parents[1]), str(pathlib.Path(__file__).resolve().parent)]
import net
from control import Control

FIT, TOO_MANY, ROUNDS, MISSED = 16, 32, 5, 50


def radio(d):
    return {n: int(v) for n, v in d.values("radio").items()}


def ping(ip):
    air = Control(os.environ["CYW_AIR"])
    try:
        return air.ask("ping", to=ip, limit_s=5)["ms"]
    finally:
        air.close()


def pings(d, at_once):
    """-> how many of them were not sent for want of a place"""
    before, times = radio(d), []
    for _ in range(ROUNDS):
        times += [f.result() for f in [net.go(ping, d.ip) for _ in range(at_once)]]
    after = radio(d)
    no_send, lost = (after[n] - before[n] for n in ("no_send", "lost"))
    missing = times.count(None)
    net.ok("%d at once: what did not go out is counted" % at_once, missing <= no_send + lost,
           "%d of %d without an answer, no_send=%d lost=%d" % (missing, len(times), no_send, lost))
    return no_send


def main():
    d = net.Board(sys.argv[1], "~/.cyw43-test-wifi")
    air = Control(os.environ["CYW_AIR"])
    air.ask("ping", to=d.ip)  # now the addresses are known
    air.ask("set", lost_from=MISSED)
    net.ok("%d at once all wait for a place" % FIT, pings(d, FIT) == 0)
    pings(d, TOO_MANY)
    air.ask("set", lost_from=0)
    d.end()
    sys.exit(net.bad > 0)


if __name__ == "__main__":
    main()
