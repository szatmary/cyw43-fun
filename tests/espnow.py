"""ESP-NOW, addons/espnow:  python tests/espnow.py PORT_A PORT_B [case ...]

    python tests/virtual/air.py --boards 2 -- tests/espnow.py PORT PORT2      (after tests/virtual/build.py -DCYW_NET_ESPNOW=1 -DCYW_NET_AP=1)

Two boards with the program tests/net, built with CYW_NET_ESPNOW. The PC only sends commands over USB. The case `network` joins
the network of ~/.cyw43-test-wifi with A, then with both, and `point` makes A an access point, which needs CYW_NET_AP.
Needs the Python package pyserial."""
import argparse, secrets, sys, time
import net
from net import Failed, note, ok
from ap import Board, Pair

OK, NO_ACK, BAD = 0, -1, -3
MOST, WAITING = 250, 8
NOBODY = "02aabbccddee"
ALL = "ff" * 6
cases = {}


def case(f):
    cases[f.__name__] = f
    return f


def same(name, got, want):
    ok(name, got == want, *([] if got == want else [got, "and not", want]))


def start(d, channel):
    v = d.values("now start %d" % channel)
    d.mac = v["mac"]
    return int(v["channel"])


def send(d, to, data, times=1):
    v = d.values("now send %s %s %d" % (to, data.hex() or "-", times))
    return int(v["result"]), int(v["failed"])


def received(d):
    """The messages that wait, as (sender, data), and how many were lost since the start"""
    found = []
    while True:
        words = d.do("now receive").words
        if words[0] == "none":
            return found, int(words[1].split("=")[1])
        v = dict(w.split("=", 1) for w in words)
        found.append((v["from"], bytes.fromhex(v["data"])))


def both_ways(a, b, what):
    """One message to each other, one to everybody, and one to nobody"""
    for d, other in ((a, b), (b, a)):
        received(other)
        data, loud = secrets.token_bytes(40), secrets.token_bytes(20)
        same("%s: %s to %s" % (what, d.name, other.name), send(d, other.mac, data), (OK, 0))
        same("%s: %s to everybody" % (what, d.name), send(d, ALL, loud), (OK, 0))
        time.sleep(0.2)
        same("%s: %s hears both" % (what, other.name), received(other)[0], [(d.mac, data), (d.mac, loud)])
    same("%s: nobody answers" % what, send(a, NOBODY, b"is anybody there?"), (NO_ACK, 1))


def apart(a, b):
    for d in (a, b):
        if d.values("info")["up"] != "0":
            d.do("leave")
        d.call("ap_stop")


@case
def alone(a, b):
    """No network anywhere"""
    apart(a, b)
    same("a channel of its own", (start(a, 6), start(b, 6)), (6, 6))
    time.sleep(0.2)
    both_ways(a, b, "alone")
    longest = secrets.token_bytes(MOST)
    same("the longest message", send(a, b.mac, longest), (OK, 0))
    same("arrives", received(b)[0], [(a.mac, longest)])
    same("one byte more is refused", send(a, b.mac, longest + b"!"), (BAD, 1))
    same("an empty one", send(a, b.mac, b""), (OK, 0))
    same("arrives too", received(b)[0], [(a.mac, b"")])
    same("a channel where not every country lets us begin", start(a, 12), 0)
    same("and it stays where it was", start(a, 0), 6)
    same("another channel", start(b, 1), 1)
    time.sleep(0.2)
    same("is not heard", send(a, b.mac, b"over there"), (NO_ACK, 1))
    same("and back", start(b, 6), 6)
    time.sleep(0.2)
    both_ways(a, b, "back")


@case
def many(a, b):
    """More than wait for the Pico, and many in a row"""
    apart(a, b)
    start(a, 6), start(b, 6)
    time.sleep(0.2)
    _, lost_before = received(b)
    r = a.do("now send %s %s 100" % (b.mac, bytes(100).hex()))
    same("100 in a row", r.words, ["result=0", "failed=0"])
    note("%.2f ms for each, 100 bytes" % (r.us / 1e5))
    found, lost = received(b)
    same("as many as can wait are kept, the others counted", (len(found), lost - lost_before), (WAITING, 100 - WAITING))
    numbered = [bytes([i]) * 10 for i in range(WAITING)]
    for data in numbered:
        send(a, b.mac, data)
    same("in their order", received(b)[0], [(a.mac, data) for data in numbered])


def join(d):
    d.start("join", 100, net.credentials(d.wifi))
    d.good()


def answers(d, what):
    """The network still works next to the messages"""
    r = d.call("icmp %s 1000" % d.values("info")["gateway"])
    ok("%s: %s reaches its router" % (what, d.name), r.ok, *r.words)


@case
def network(a, b):
    """A in a network, then both"""
    apart(a, b)
    start(a, 1)
    join(a)
    channel = start(a, 0)
    ok("it is where the network is", 1 <= channel <= 13, channel)
    if channel > 11:
        note("channel %d: a board without a network may not begin there, so that part is left out" % channel)
    else:
        same("the other one goes there", start(b, channel), channel)
        time.sleep(0.2)
        both_ways(a, b, "one in a network")
        answers(a, "one in a network")
    join(b)
    same("both are there", start(b, 0), channel)
    both_ways(a, b, "both in a network")
    answers(a, "both in a network")
    answers(b, "both in a network")
    a.do("leave")
    time.sleep(0.5)
    same("after it has left, A is on its own channel again", start(a, 0), 1)
    b.do("leave")
    same("B on its own", start(b, 1), 1)
    time.sleep(0.2)
    both_ways(a, b, "after the network")


@case
def point(a, b):
    """A is an access point"""
    if a.call("stations").words[:1] == ["USAGE"]:
        note("A has no access point: left out")
        return
    apart(a, b)
    start(a, 1)
    p = Pair(a, b)
    p.open(11)
    same("it is where the access point is", start(a, 0), 11)
    same("B comes there, in no network", start(b, 11), 11)
    time.sleep(0.2)
    both_ways(a, b, "an access point and a stranger")
    p.together()
    same("B is a station of A", start(b, 0), 11)
    both_ways(a, b, "an access point and its station")
    b.do("leave")
    a.do("ap_stop")
    time.sleep(1)
    same("after it, A is on its own channel again", start(a, 0), 1)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("port_a")
    p.add_argument("port_b")
    p.add_argument("cases", nargs="*", metavar="case", help=" ".join(cases))
    args = p.parse_args()
    a, b = Board("A", args.port_a), Board("B", args.port_b)
    for name in args.cases or cases:
        note("---- " + name)
        try:
            cases[name](a, b)
        except Failed as e:
            ok(name, False, e)
    apart(a, b)
    sys.exit(net.bad > 0)


if __name__ == "__main__":
    main()
