"""802.11n against 802.11g on one board, in turns:  python tests/ht_compare.py PORT [--rounds N] [--mb N]
with the program tests/net on the board, built with CYW_NET_BARE and CYW_NET_TIGHT. The PC is the peer, as for tests/net.py.

Each round joins without 802.11n and with it, and moves the same data to the board and from it. For each direction it shows
the speed, and from the counters of the radio (command `radio`) for each MB: how long the receiver was on, the frames that came
and how many of them a second time, the questions before frames (RTS), our own frames on air and those that were lost. Less of
each is better, the speed comes last. It fails only if data is wrong or a transfer does not end."""

import argparse, sys, time
import net
from net import MB, go, ok, pattern, read

KEYS = ("ms", "off_ms", "good", "again", "rts", "sent", "lost", "aggregates", "parts")


def counters(d):
    v = d.values("radio")
    return {k: int(v.get(k, 0)) for k in KEYS}, {k: int(x) for k, x in v.items() if k.startswith("at_")}


def measured(d, name, size, work):
    before, rates_before = counters(d)
    t = time.perf_counter()
    work()
    s = time.perf_counter() - t
    after, rates = counters(d)
    v = {k: after[k] - before[k] for k in KEYS}
    v["ms"] = after["ms"]  # it counts from one call to the next
    mb = size / MB
    rates = {k[3:]: n - rates_before.get(k, 0) for k, n in rates.items() if n - rates_before.get(k, 0)}
    print("     %-5s %4.0f KB/s, for each MB: receiver on %4.0f ms, %4.0f frames came (%.0f twice, %.0f in %.0f aggregates), %3.0f RTS, "
          "%4.0f sent, %2.0f lost. Data at: %s" % (name, size / 1024 / s, (v["ms"] - v["off_ms"]) / mb, v["good"] / mb, v["again"] / mb,
                                                  v["parts"] / mb, v["aggregates"] / mb, v["rts"] / mb, v["sent"] / mb, v["lost"] / mb,
                                                  " ".join("%s=%d" % x for x in sorted(rates.items(), key=lambda x: -x[1]))), flush=True)
    return size / 1024 / s, (v["ms"] - v["off_ms"]) / mb


def transfers(d, size):
    fd, s = d.outgoing()
    results = []

    def to_board():
        sent = go(s.sendall, pattern(8, size))
        d.do("pull %d %d 8 8192" % (fd, size), 120)
        sent.result()

    def from_board():
        d.start("push %d %d 7 8192" % (fd, size), 120)
        got = read(s, size)
        d.good()
        if got != pattern(7, size):
            ok("data from the board", False)

    results.append(measured(d, "to", size, to_board))
    results.append(measured(d, "from", size, from_board))
    d.close(fd)
    s.close()
    return results


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("port")
    p.add_argument("--rounds", type=int, default=3)
    p.add_argument("--mb", type=int, default=2)
    p.add_argument("--wifi", default="~/.cyw43-test-wifi")
    a = p.parse_args()
    d = net.Board(a.port, a.wifi)
    sums = {}
    for r in range(a.rounds):
        for ht in (0, 1):
            d.do("leave")
            d.do("ht %d" % ht)
            d.join()
            print("-- round %d, %s" % (r + 1, "802.11n" if ht else "802.11g"), flush=True)
            for i, v in enumerate(transfers(d, a.mb * MB)):
                sums.setdefault((ht, i), []).append(v)
    for (ht, i), v in sorted(sums.items()):
        print("%s %-4s: %4.0f KB/s, receiver on %4.0f ms for each MB, on average" % (
            "802.11n" if ht else "802.11g", ("to", "from")[i], sum(x[0] for x in v) / len(v), sum(x[1] for x in v) / len(v)))
    d.end()
    print("ALL OK" if not net.bad else "%d FAILED" % net.bad)
    sys.exit(net.bad > 0)


if __name__ == "__main__":
    main()
