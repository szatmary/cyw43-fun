"""Another access point, on boards:  python tests/roam.py PORT_A PORT_B PORT_C [rounds]

Three boards with the program tests/net and our own firmware (CYW_NET_BARE, CYW_NET_TIGHT), A and B built with CYW_NET_AP.
A and B open two networks with one random name and password, on channels 1 and 6, and C joins one of them. Then:

  quiet     C has nothing to do for 30 s: it stays where it is. Shown: the share of the time with its receiver off
  vanishes  the access point of C starts its chip anew, as when its power is cut. How long until C has an address at the other one

A and B each are a network of their own, with their own DHCP, which C notices as the router has another address: so it
asks for an address anew. The way without that, in one network, is tested on the PC (tests/virtual/roam.py).
The PC only sends commands over USB."""

import sys, time
import net
from net import note, ok
from ap import Board, Pair

CHANNELS = 1, 6


def radio(c):
    return {k: int(v) for k, v in c.values("radio").items() if v.lstrip("-").isdigit()}


def where(points, c):
    """The access point that has C in its list, with an address"""
    for p in points:
        if p.stations():
            return p


def off_share(c, seconds):
    """Percent of the time with the receiver off, while nothing happens"""
    before = radio(c)
    began = time.time()
    time.sleep(seconds)
    after = radio(c)
    return 100 * (after["off_ms"] - before["off_ms"]) / ((time.time() - began) * 1000), after


def vanishes(pair, points, c, ports):
    home = where(points, c)
    other = points[1 - points.index(home)]
    i = points.index(home)
    before = radio(c)
    home.start("restart")  # of the Pico. The chip goes on as an access point until the Pico starts it anew
    home.s.close()
    time.sleep(3)
    end = time.time() + 30
    while True:
        try:
            points[i] = home = Board(home.name, ports[i], start=False)
            break
        except (OSError, net.Lost):
            if time.time() > end:
                raise
            time.sleep(0.5)
    began = time.time()
    home.start("start")
    down = back = None
    while time.time() - began < 40 and not back:
        up = c.values("info")["up"] == "1"
        if not up and not down:
            down = time.time() - began
        if up and other.stations():
            back = time.time() - began
    after = radio(c)
    ok("vanishes", bool(back), "at the other access point with an address after %s s" % ("%.1f" % back if back else "more than 40"),
       "the address was gone after %s s" % ("%.1f" % down if down else "-"),
       "frames of C: sent=%d lost=%d joins=%d" % (after["sent"] - before["sent"], after["lost"] - before["lost"], after["joins"] - before["joins"]))
    home.good()  # back for the next round
    home.state["started"] = "1"
    home.begin()
    open_point(pair, home, CHANNELS[i])
    return back


def open_point(pair, point, channel):
    r = point.with_secret("ap %d 0" % channel, pair.name, pair.password)
    if not r.ok:
        raise net.Failed("ap: " + " ".join(r.words))


def main():
    ports = sys.argv[1:4]
    rounds = int(sys.argv[4]) if len(sys.argv) > 4 else 3
    points = [Board("A", ports[0]), Board("B", ports[1])]
    c = Board("C", ports[2])
    pair = Pair(points[0], c)
    for point, channel in zip(points, CHANNELS):
        open_point(pair, point, channel)
    r = pair.join()
    ok("C joins", r.ok, "%.1f s" % (r.us / 1e6), *r.words)
    time.sleep(2)
    share, state = off_share(c, 30)
    ok("quiet", c.values("info")["up"] == "1" and where(points, c) is not None, "receiver off for %.0f %% of 30 s" % share,
       "joins=%d since the start" % state["joins"])
    times = []
    for _ in range(rounds):
        back = vanishes(pair, points, c, ports)
        if back:
            times.append(back)
        time.sleep(5)
    note("vanishes: %s s" % ", ".join("%.1f" % t for t in times))
    share, state = off_share(c, 30)
    ok("quiet at the end", c.values("info")["up"] == "1", "receiver off for %.0f %% of 30 s" % share, "joins=%d since the start" % state["joins"])
    for d in (*points, c):
        d.do("leave") if d is c else d.call("ap_stop")
    sys.exit(net.bad > 0)


if __name__ == "__main__":
    main()
