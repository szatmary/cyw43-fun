"""A board between two access points of one name and one network:

    python tests/virtual/air.py --point 11:-50 -- tests/virtual/roam.py PORT [case ...]

The PC sends a small message every 5 ms, and the board returns it, by UDP and by TCP. Then something happens to the access points.
Shown for each case: the longest time without an answer, which frames the board has sent apart from the data, and where it is
afterwards. Then, without traffic: for how much of the time its receiver is off, next to a good access point and next to a weak one."""
import os, pathlib, socket, sys, time

sys.path[:0] = [str(pathlib.Path(__file__).resolve().parents[1]), str(pathlib.Path(__file__).resolve().parent)]
import net, stalls

air = stalls.air
GOOD, OTHER, WEAK = -40, -50, -75  # how strong they are heard. Below -68 the board looks for another one
HOME, ELSEWHERE = 6, 1  # the channel of access point 0, and the one that it goes to
FRAMES = "from boards: "


def status():
    return air.ask("status")


def where():
    """The number of the access point that has the board, or None"""
    stations = status()["stations"]
    return stations.index(1) if sum(stations) == 1 else None


def switch(point, on):
    if status()["on"][point] != on:
        air.ask("on" if on else "off", point=point)


def settle(d):
    """Both access points are there and are what they say, and the board joins anew: it takes the stronger one, 0, has heard
    the other one, and knows nothing of what was before"""
    d.do("leave")
    for point, dbm in enumerate((GOOD, OTHER)):
        air.ask("signal", point=point, dbm=dbm)
        air.ask("fake", point=point, on=0)
        switch(point, True)
    air.ask("channel", point=0, to=HOME, beacons=0)
    time.sleep(0.2)
    d.join()
    time.sleep(0.5)
    return where() == 0


def frames(before, after):
    """What the board has sent apart from data"""
    kinds = {k[len(FRAMES):]: after[k] - before.get(k, 0) for k in after if k.startswith(FRAMES) and k != FRAMES + "data"}
    return ", ".join("%d %s" % (n, k) for k, n in sorted(kinds.items()) if n) or "nothing"


def vanishes(pause):
    """The one in use is gone without a word, as when its power is cut"""
    air.ask("off", point=where())
    time.sleep(4)


def weaker(pause):
    """The one in use is heard faintly, as when the board is carried away from it"""
    air.ask("signal", point=0, dbm=WEAK)
    time.sleep(4)


def both_weak(pause):
    """Nothing is gained by a move"""
    for point in 0, 1:
        air.ask("signal", point=point, dbm=WEAK)
    time.sleep(12)


def there_and_back(pause):
    """After a move the old one is the better one at once"""
    air.ask("signal", point=0, dbm=WEAK)
    time.sleep(3)
    air.ask("signal", point=0, dbm=GOOD)
    air.ask("signal", point=1, dbm=WEAK)
    time.sleep(8)


def forged_weak(pause):
    """Somebody sends faint beacons in the name of the good access point, between its own"""
    air.ask("beacon", times=80, early_ms=50, dbm=-90)
    time.sleep(8)


def forged_goodbye(pause):
    """Somebody tells the board in the name of its access point that it is thrown out"""
    air.ask("goodbye", point=0)
    time.sleep(3)


def fake(pause):
    """The one in use is weak, and the strong one with our name is somebody else's, who has no password"""
    air.ask("fake", point=1, on=1)
    air.ask("signal", point=1, dbm=GOOD)
    air.ask("signal", point=0, dbm=WEAK)
    time.sleep(12)


def channel(pause):
    """The one in use goes to another channel, and three beacons say so before. There is no other access point"""
    air.ask("off", point=1)
    air.ask("channel", point=0, to=ELSEWHERE)
    time.sleep(4)


def channel_frame(pause):
    """The same, and a frame to the board says it first"""
    air.ask("off", point=1)
    air.ask("channel", point=0, to=ELSEWHERE, frame=1)
    time.sleep(4)


def channel_unannounced(pause):
    """It goes without a word, or the board has missed the news"""
    air.ask("off", point=1)
    air.ask("channel", point=0, to=ELSEWHERE, beacons=0)
    time.sleep(4)


def forged_channel(pause):
    """Somebody says in the name of the access point that it changes its channel, five times"""
    air.ask("beacon", times=5, early_ms=95, channel=ELSEWHERE)  # right behind a beacon, so the next real one does not take it back
    time.sleep(4)


SAME_KEYS = {"channel", "channel_frame", "channel_unannounced", "forged_channel"}  # the board must not join anew in these

CASES = {
    # name: (what happens, where the board is after it, the longest time without an answer that is allowed in s,
    #        the most questions "who is there" that it may send)
    "vanishes": (vanishes, 1, 2.5, 30),
    "weaker": (weaker, 1, 1.0, 6),
    "forged_weak": (forged_weak, 0, 0.3, 0),
    "forged_goodbye": (forged_goodbye, 0, 1.0, 0),
    "both_weak": (both_weak, 0, 0.5, 30),
    "there_and_back": (there_and_back, 1, 1.0, 30),
    "fake": (fake, 0, 1.0, 30),
    "channel": (channel, 0, 0.3, 0),
    "channel_frame": (channel_frame, 0, 0.3, 0),
    "channel_unannounced": (channel_unannounced, 0, 2.5, 30),
    "forged_channel": (forged_channel, 0, 0.6, 0),
}


def measure(d, name, kind):
    disturb, goal, limit, questions = CASES[name]
    if not settle(d):
        net.ok("%s %s" % (name, kind), False, "the board did not join access point 0 first")
        return
    before, was = stalls.radio(d), status()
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
    now, at = status(), where()  # the UDP side of the board waits 30 s for more, and much can happen in that time
    answer = d.finish()
    after = stalls.radio(d)
    times = [t for t, _ in came]
    gap = max((b - a for a, b in zip(times, times[1:])), default=0)
    missing = sent - len({n for _, n in came})
    asked = now.get(FRAMES + "who is there", 0) - was.get(FRAMES + "who is there", 0)
    joins = after["joins"] - before["joins"]
    good = answer.ok and at == goal and gap <= limit and asked <= questions and not (kind == "tcp" and missing)
    good = good and not (name in SAME_KEYS and joins)
    net.ok("%s %s" % (name, kind), good, "longest gap %.0f ms, %d of %d did not come, now at access point %s, joins=%d; sent: %s" % (
        gap * 1000, missing, sent, at, joins, frames(was, now)),
        *(() if answer.ok else ("the board: " + " ".join(answer.words),)))
    d.clean()


def quiet(d, name, signals, seconds=30):
    """Nothing to do. The share of the time with the receiver off, and what the board sends"""
    settle(d)
    for point, dbm in enumerate(signals):
        air.ask("signal", point=point, dbm=dbm)
    time.sleep(3)
    before, was, began = stalls.radio(d), status(), time.monotonic()
    time.sleep(seconds)
    after, now, took = stalls.radio(d), status(), time.monotonic() - began
    share = (after["off_ms"] - before["off_ms"]) / 10 / took
    net.ok("quiet, %s" % name, where() == 0, "receiver off for %.0f %% of %.0f s; sent: %s" % (share, took, frames(was, now)))


def main():
    d = net.Board(sys.argv[1], "~/.cyw43-test-wifi")
    for name in sys.argv[2:] or CASES:
        for kind in "udp", "tcp":
            measure(d, name, kind)
    if not sys.argv[2:]:
        quiet(d, "a good access point", (GOOD, OTHER))
        quiet(d, "two weak ones", (WEAK, WEAK))
    d.end()
    sys.exit(net.bad > 0)


if __name__ == "__main__":
    main()
