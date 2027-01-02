"""A board between two access points of one name and one network:

    python tests/virtual/air.py --point 11:-50 -- tests/virtual/roam.py PORT [case ...]

The PC sends a small message every 5 ms, and the board returns it, by UDP and by TCP. Then something happens to the access points.
Shown for each: the longest time without an answer, what the board has sent and counted, and where it is afterwards."""
import os, pathlib, socket, sys, time

sys.path[:0] = [str(pathlib.Path(__file__).resolve().parents[1]), str(pathlib.Path(__file__).resolve().parent)]
import net, stalls

air = stalls.air
HOME, OTHER = -40, -50  # how strong the two are when nothing else is said


def where():
    """The number of the access point that has the board, or None"""
    stations = air.ask("status")["stations"]
    return stations.index(1) if sum(stations) == 1 else None


def switch(point, on):
    if air.ask("status")["on"][point] != on:
        air.ask("on" if on else "off", point=point)


def settle(d, home, signals=(HOME, OTHER)):
    """Both access points are there, and the board is at `home`"""
    for point, dbm in enumerate(signals):
        air.ask("signal", point=point, dbm=dbm)
    switch(home, True)
    if where() != home:
        switch(1 - home, False)
        end = time.monotonic() + 20
        while where() != home and time.monotonic() < end:
            time.sleep(0.1)
    switch(1 - home, True)
    time.sleep(0.5)
    return where() == home


def vanishes(pause):
    """The one in use is gone without a word, as when its power is cut"""
    air.ask("off", point=where())
    time.sleep(12)


CASES = {
    # name: (what happens, where the board is before and after it, the longest gap that is allowed in s)
    "vanishes": (vanishes, 0, 1, None),
}


def measure(d, name, kind):
    disturb, home, goal, limit = CASES[name]
    if not settle(d, home):
        net.ok("%s %s" % (name, kind), False, "the board did not get to access point %d first" % home)
        return
    before = stalls.radio(d)
    if kind == "tcp":
        listener, port = d.listener()
        s = d.peer()
        s.connect((d.ip, port))
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        d.start("serve %d 1" % listener, 90)
    else:
        fd, port = d.bound("udp")
        s = d.udp_peer()
        s.connect((d.ip, port))
        d.start("udp_echo %d 1000000 30000" % fd, 90)
    sent, came, over = stalls.traffic(s, kind == "tcp", disturb)
    answer = d.finish()
    after = stalls.radio(d)
    times = [t for t, _ in came]
    gap = max((b - a for a, b in zip(times, times[1:])), default=0)
    now = where()
    good = answer.ok and now == goal and (limit is None or gap <= limit)
    changed = {n: after[n] - before[n] for n in ("sent", "lost", "joins", "off_ms")}
    net.ok("%s %s" % (name, kind), good, "longest gap %.0f ms, %d of %d did not come, now at access point %s, %s" % (
        gap * 1000, sent - len({n for _, n in came}), sent, now, " ".join("%s=%d" % x for x in changed.items())),
        *(() if answer.ok else ("the board: " + " ".join(answer.words),)))
    d.clean()


def main():
    d = net.Board(sys.argv[1], "~/.cyw43-test-wifi")
    for name in sys.argv[2:] or CASES:
        for kind in "udp", "tcp":
            measure(d, name, kind)
    d.end()
    sys.exit(net.bad > 0)


if __name__ == "__main__":
    main()
