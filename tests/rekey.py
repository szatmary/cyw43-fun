"""New WPA2 keys while connections are open:  python tests/rekey.py PORT_A PORT_B [case ...]

Two boards with the program tests/net, built with CYW_NET_AP and CYW_NET_REKEY. B may also have our own firmware (CYW_NET_BARE).
A opens a network with a random name and password, B joins it. The firmware of A never renews its keys on its own;
tests/net/rekey_chip.c makes its authenticator do it, for the group key or the pairwise keys. The PC only sends commands over USB.
The case `homekit` only runs when asked for: B has the program homekit_board of tests/homekit then, and the controller on
this PC talks to it through a socket of A. It needs the Python package cryptography."""

import argparse, collections, signal, struct, sys, time
import ap, net
from ap import HERE, ME, Pair
from net import Failed, Lost, note, ok, speed

MB = 1 << 20
LOSSES = {5, 6, 11, 12, 16, 49}  # events of the link, and CYW43_EV_ICV_ERROR
KEYED = "46/6/0/0"  # CYW43_EV_PSK_SUP, done: after joining and after each renewal
cases = {}


def case(f):
    cases[f.__name__] = f
    return f


def renewals(a):
    return {k: int(v) for k, v in a.values("rekey count").items()}


def renew(a, kind):
    before = renewals(a)
    a.do("rekey once " + kind)
    end = time.time() + 6
    while (now := renewals(a))[kind] == before[kind]:
        if time.time() > end:
            raise Failed("no renewal: %s" % now)
        time.sleep(0.02)
    if kind == "group" and now["index"] == before["index"]:
        raise Failed("still the old group key")


class Renewing:
    """A renews its group key every `ms`, or as soon as the devices have answered"""

    def __init__(s, a, ms):
        s.a, s.ms = a, ms

    def __enter__(s):
        s.before = renewals(s.a)
        s.a.do("rekey every %d group" % s.ms)
        return s

    def so_far(s):
        return renewals(s.a)["group"] - s.before["group"]

    def __exit__(s, *error):
        s.a.do("rekey every 0 group")
        time.sleep(5)  # the last one ends
        # B reports a key again each time A repeats its message, so B got it. Why A misses answers under load is not known
        note("%d renewals, A missed the answer to %d" % (s.so_far(), renewals(s.a)["unanswered"] - s.before["unanswered"]))


class Events:
    """What the vendor firmware of B has told since the last look"""

    def __init__(s, d):
        s.d = d
        s.look()

    def look(s):
        """-> (new keys, was the link lost?, all of it)"""
        count, *events = s.d.do("events").words
        assert int(count) == len(events), "too many events"
        seen = collections.Counter(events)
        lost = [e for e in seen if int(e.split("/")[0]) in LOSSES or e.startswith("46/") and e != KEYED]
        return seen[KEYED], bool(lost), "events type/status/reason/flags: %s" % dict(seen)


class Counts:
    """The same of our own firmware, which has no events but counts"""

    def __init__(s, d):
        s.d, s.before = d, {}
        s.look()

    def look(s):
        now = {k: int(v) for k, v in s.d.values("radio").items()}
        new = {k: now[k] - s.before.get(k, 0) for k in ("joins", "keys", "old", "wrong", "lost", "no_send")}
        s.before = now
        return new["keys"], new["joins"] > 0, " ".join("%s=%d" % i for i in new.items())


def still_joined(p, least):
    """B has heard of every new key, and did not lose the link"""
    keys, lost, all_ = p.heard.look()
    ok("B got the keys and stayed in the network", keys >= least and not lost and p.b.values("info")["up"] == "1", all_)


@case
def idle(p):
    "Nothing else going on: the link and the address stay"
    before = p.b.values("info")
    with Renewing(p.a, 500) as keys:
        time.sleep(20)
    ok("same address", p.b.values("info") == before, before["ip"])
    still_joined(p, keys.so_far())


@case
def tcp(p):
    "TCP in both directions, each until there were 10 renewals"
    listener, port = p.a.listener()
    fd = p.b.open()
    p.b.do("connect %d %s %d" % (fd, ME, port))
    other, _ = p.a.accept(listener)
    for sender, out, receiver, into in (p.b, fd, p.a, other), (p.a, other, p.b, fd):
        def move():
            receiver.start("pull %d %d 7 4096" % (into, MB), 60)
            sender.start("push %d %d 7 4096" % (out, MB), 60)
            r = receiver.finish()
            s = sender.finish()
            if not (r.ok and s.ok):
                raise Failed("%s to %s: %s %s" % (sender.name, receiver.name, r.words, s.words))
            return r.us
        usual = [move() for _ in range(5)]
        times = []
        with Renewing(p.a, 300) as keys:
            while keys.so_far() < 10:
                times.append(move())
        still_joined(p, keys.so_far())
        ok("%s to %s, %d MB" % (sender.name, receiver.name, len(times)), True, "slowest and mean with new keys",
           speed(MB, max(times)), speed(MB * len(times), sum(times)), "without", speed(MB, max(usual)),
           speed(MB * 5, sum(usual)))


@case
def udp(p, rounds=10):
    "Broadcasts of A, which are encrypted with the group key, and echoes after each renewal"
    a, a_port = p.a.bound("udp")
    b, port = p.b.bound("udp")
    p.a.do("option %d broadcast 1" % a)
    p.b.do("timeout %d r 1000" % b)

    def everybody():
        good = 0
        for i in range(10):
            p.a.do("sendto %d %s %d 200 %d" % (a, HERE + "255", port, i))
            good += p.b.call("recvfrom %d 1472" % b).ok
        return good

    usual = [everybody() for _ in range(rounds)]
    arrived = []
    for _ in range(rounds):
        renew(p.a, "group")
        arrived.append(everybody())
    still_joined(p, rounds)
    ok("broadcasts after a new group key", sum(arrived) >= 9 * rounds and min(arrived) >= 7,
       "%d of %d, without %d" % (sum(arrived), 10 * rounds, sum(usual)))


@case
def pair(p, rounds=5):
    """New pairwise keys while B sends. The vendor firmware of A can begin with the old numbers then (fresh() in firmware/wifi/ccmp.c),
    and that of B can lose the connection and has to come back on its own. Ours has to go on"""
    times = []
    for _ in range(rounds):
        listener, port = p.a.listener()
        fd = p.b.open()
        p.b.do("connect %d %s %d" % (fd, ME, port))
        other, _ = p.a.accept(listener)
        p.a.do("timeout %d r 2000" % other)
        p.b.do("timeout %d w 2000" % fd)
        p.a.do("rekey every 1000 pair")
        p.a.start("pull %d %d 7 4096" % (other, 4 * MB), 60)
        p.b.start("push %d %d 7 4096" % (fd, 4 * MB), 60)
        went_on = p.a.finish().ok & p.b.finish().ok
        p.a.do("rekey every 0 pair")
        start = time.time()
        p.a.clean()
        p.b.clean()
        while not (p.b.values("info")["up"] == "1" and ap.answers(p)):
            if time.time() > start + 30:
                raise Failed("B does not come back")
            p.a.clean()
            p.b.clean()
            time.sleep(0.2)
        times.append("went on" if went_on else "%.1f s" % (time.time() - start))
        p.a.clean()
        p.b.clean()
        time.sleep(5)
    keys, lost, all_ = p.heard.look()
    ok("B is there again", isinstance(p.heard, Events) or not lost and set(times) == {"went on"}, "after", ", ".join(times))
    note(all_)


class ThroughA:
    """A socket of A, for the controller on this PC"""

    def __init__(s, a, address, seconds):
        s.a, s.seconds = a, seconds
        s.fd = a.open()
        r = a.call("connect %d %s %d" % (s.fd, *address))
        if not r.ok:
            raise OSError(*r.words)

    def settimeout(s, seconds):
        s.seconds = seconds

    def sendall(s, data):
        for i in range(0, len(data), 256):
            r = s.a.call("say %d %s" % (s.fd, data[i:i + 256].hex()))
            if not r.ok:
                raise OSError(*r.words)

    def recv(s, most):
        s.a.do("timeout %d r %d" % (s.fd, s.seconds * 1000))
        r = s.a.call("hear %d" % s.fd, s.seconds + 5)
        if not r.ok:
            raise OSError(*r.words)
        return bytes.fromhex(r.words[1]) if r.words[0] != "0" else b""

    def close(s):
        s.a.close(s.fd)


def multicast(a, rounds=20):
    """How many of 20 questions to 224.0.0.251 the accessory answers"""
    fd, _ = a.bound("udp")
    a.do("timeout %d r 1000" % fd)
    question = struct.pack(">6H", 1, 0, 1, 0, 0, 0) + b"\4_hap\4_tcp\5local\0" + struct.pack(">2H", 12, 1)
    good = 0
    for _ in range(rounds):
        a.do("say %d %s 224.0.0.251 5353" % (fd, question.hex()))
        good += a.call("hear %d" % fd).ok
    a.close(fd)
    return good


def homekit(a, port_b, wifi, minutes):
    "A HomeKit session: writes, reads and events, with new connections between them"
    import homekit_board
    b = homekit_board.Board(port_b, wifi, lambda address, seconds: ThroughA(a, address, seconds))
    b.fresh()
    owner, c = b.paired()
    c.close()
    joined = len(b.wifi_events)
    usual = multicast(a)
    try:
        note("without new keys:", homekit_board.use(b, owner, 60))
        with Renewing(a, 5000) as keys:
            note("with new keys:", homekit_board.use(b, owner, minutes * 60))
            arrived = multicast(a)
        ok("questions by multicast", arrived >= 17, "%d of 20, without new keys %d" % (arrived, usual))
    finally:
        note(b.state())
    heard = [text.split(" flags")[0] for _, text in b.wifi_events[joined:]]
    ok("new keys, and no other event", len(heard) >= keys.so_far() and set(heard) == {"key type=46 status=6 reason=0"},
       collections.Counter(heard))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("port_a")
    parser.add_argument("port_b")
    parser.add_argument("cases", nargs="*")
    parser.add_argument("--minutes", type=int, default=5, help="of the case homekit, default 5")
    o = parser.parse_args()
    if unknown := set(o.cases) - set(cases) - {"homekit"}:
        parser.error("unknown cases: " + " ".join(sorted(unknown)))
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))  # so that `finally` closes the network
    accessory = o.cases == ["homekit"]
    p = Pair(ap.Board("A", o.port_a), None if accessory else ap.Board("B", o.port_b))
    try:
        p.open()
        p.a.do("rekey prepare")
        if accessory:
            homekit(p.a, o.port_b, (p.name, p.password), o.minutes)
        else:
            p.together()
            p.heard = (Events if p.b.call("events").ok else Counts)(p.b)
            for name in o.cases or cases:
                print("--", name, flush=True)
                try:
                    cases[name](p)
                except Failed as e:
                    ok(name, False, e)
                p.heard.look()
                for d in p.a, p.b:
                    d.clean()
            ap.memory(p.b)
        ap.memory(p.a)
    except Lost as e:
        ok("still there", False, e)
    finally:
        for d, command in (p.b, "leave"), (p.a, "ap_stop"):
            if d:
                if d.command:
                    d.finish()
                d.do(command)
    print("ALL OK" if not net.bad else "%d FAILED" % net.bad)
    sys.exit(net.bad > 0)


if __name__ == "__main__":
    main()
