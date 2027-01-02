"""Multicast DNS of addons/mdns on a board with tests/net, built with -DCYW_NET_MDNS=ON:

    python tests/mdns.py PORT [--seconds 20]
    python tests/virtual/air.py -- tests/mdns.py PORT      (after tests/virtual/build.py -DCYW_NET_MDNS=1)

The PC is the other device: it asks the group 224.0.0.251 and listens there, next to the responder of the system, which
keeps its port. With a virtual board the air passes the datagrams. At the end it measures how long the receiver of our
own firmware was off, without questions and with one each second. A board without the option only does that
part, for the comparison. Needs ~/.cyw43-test-wifi as tests/net.py, and the Python package pyserial."""
import argparse, os, pathlib, random, socket, struct, sys, time

sys.path[:0] = [str(pathlib.Path(__file__).resolve().parent), str(pathlib.Path(__file__).resolve().parent / "virtual")]
import net
from mdns_native import A, ANY, PTR, SRV, TXT, answer, encode, message, question

GROUP, PORT = "224.0.0.251", 5353
UNICAST = 0x8000  # in the class of a question: answer only me


class Real:
    """The group on the network of this PC, on the interface towards the board"""

    def __init__(r, d):
        r.ip = d.ip
        r.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        r.s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        r.s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        r.s.bind(("", PORT))
        here = socket.inet_aton(d.pc)
        r.s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(GROUP) + here)
        r.s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, here)
        r.s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        r.s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
        r.s.setblocking(False)

    def send(r, data):
        r.s.sendto(data, (GROUP, PORT))

    def heard(r):
        """What the board has sent to the group since the last call"""
        found = []
        while True:
            try:
                data, source = r.s.recvfrom(9000)
            except BlockingIOError:
                return found
            if source == (r.ip, PORT):
                found.append(data)


class Virtual:
    """The same in the network of virtual boards, through the commands of the air"""

    def __init__(v, d):
        from control import Control
        v.ip, v.air = d.ip, Control(os.environ["CYW_AIR"])
        v.air.ask("ping", to=d.ip)  # now the air knows where the board is

    def send(v, data):
        v.air.ask("group", to=GROUP, port=PORT, from_port=PORT, data=data.hex())

    def heard(v):
        return [bytes.fromhex(data) for source, from_port, to, port, data in v.air.ask("groups")["datagrams"]
                if (source, from_port, to, port) == (v.ip, PORT, GROUP, PORT)]


def records(group, seconds, wanted=lambda found: False):
    """{(name, type): record} of all that the board sends to the group in this time, or until `wanted` says it is enough"""
    found, end = {}, time.monotonic() + seconds
    while time.monotonic() < end and not wanted(found):
        for data in group.heard():
            m = message(data)
            found.update({(r.name, r.type): r for r in m.answers + m.additional})
        time.sleep(0.02)
    return found


def asked(group, name, type, key, seconds=3):
    """Asks until the record `key` comes, as a resolver does, since a frame to a group is never repeated by the radio"""
    found, end = {}, time.monotonic() + seconds
    while key not in found and time.monotonic() < end:
        group.send(question(name, type))
        found.update(records(group, 1.1, lambda f: key in f))  # it answers a question at most once a second
    return found


def announced(d, group, host, service, kind):
    d.do("mdns host " + host)
    slot = int(d.do("mdns add %s %s 8080 path=/ v=1" % (service, kind)).words[0])
    full = "%s.%s.local" % (service, kind)
    found = records(group, 6, lambda f: (full, TXT) in f and (host + ".local", A) in f)
    net.ok("announces its address", (r := found.get((host + ".local", A))) and r.data == d.ip and r.ttl == 120, r)
    net.ok("and its service", (r := found.get((full, SRV))) and r.data == (8080, host + ".local"), r)
    net.ok("with its texts", (r := found.get((full, TXT))) and r.data == ["path=/", "v=1"], r)
    net.same("the name it uses", d.values("mdns name").get("name"), host)
    return slot, full


def questions(d, group, host, kind, full):
    time.sleep(1.2)  # a record goes to the group at most once a second
    group.heard()
    found = asked(group, host + ".local", A, (host + ".local", A))
    net.ok("answers for its name", (r := found.get((host + ".local", A))) and r.data == d.ip, sorted(found))
    time.sleep(1.2)
    found = asked(group, kind + ".local", PTR, (kind + ".local", PTR))
    net.ok("answers for its kind of service", (r := found.get((kind + ".local", PTR))) and r.data == full, r)
    net.ok("with port, texts and address", {(full, SRV), (full, TXT), (host + ".local", A)} <= found.keys(), sorted(found))
    time.sleep(2.5)  # an answer to the last question may still be on its way
    group.heard()
    group.send(question("nobody-%s.local" % host, A))
    net.ok("not for other names", not (found := records(group, 1.5)), sorted(found))


def alone(d, host):
    """A program that knows only plain DNS: from its own port, and it gets the answer there"""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(1)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(d.pc))
        m = None
        for _ in range(3):
            s.sendto(question(host + ".local", A, id=0x1234), (GROUP, PORT))
            try:
                data, source = s.recvfrom(9000)
            except TimeoutError:
                continue
            m = message(data)
            break
        good = m and source == (d.ip, PORT) and m.id == 0x1234 and [(r.name, r.data) for r in m.answers] == [(host + ".local", d.ip)]
        net.ok("answers a plain resolver at its port", good, m)


def changes(d, group, slot, full):
    time.sleep(1.2)
    group.heard()
    d.do("mdns change %d v=2" % slot)
    found = records(group, 4, lambda f: (full, TXT) in f)
    net.ok("new texts are announced", (r := found.get((full, TXT))) and r.data == ["v=2"], found.get((full, TXT)))
    time.sleep(1.2)
    group.heard()
    d.do("mdns remove %d" % slot)
    found = records(group, 2, lambda f: (full, SRV) in f)
    net.ok("a removed service says goodbye", (r := found.get((full, SRV))) and r.ttl == 0, found.get((full, SRV)))


def taken(d, group, host):
    """Somebody else has the name that the board wants next: it takes another one"""
    other = host + "x"
    claim = answer(other + ".local", A, socket.inet_aton(d.pc))
    d.do("mdns host " + other)
    end = time.monotonic() + 8
    while time.monotonic() < end and d.call("mdns name").words[:1] != ["name=%s-2" % other]:
        group.send(claim)
        time.sleep(0.1)
    net.same("a name that is taken", d.call("mdns name").words[:1], ["name=%s-2" % other])
    d.do("mdns host " + host)
    records(group, 6, lambda f: (host + ".local", A) in f)


def off_share(d, group, seconds, ask=None):
    """How much of the time the receiver was off, in percent. Only our own firmware counts that"""
    radio = d.call("radio")
    if not radio.ok:
        return None
    before, began = int(d.values("radio")["off_ms"]), time.monotonic()
    while time.monotonic() < began + seconds:
        if ask:
            group.send(ask)
        time.sleep(1)
    off, ms = int(d.values("radio")["off_ms"]) - before, (time.monotonic() - began) * 1000
    return 100 * off / ms


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("port")
    p.add_argument("--seconds", type=int, default=20, help="for each measurement of the receiver")
    a = p.parse_args()
    d = net.Board(a.port, "~/.cyw43-test-wifi")
    group = Virtual(d) if "CYW_AIR" in os.environ else Real(d)
    tag = "%04x" % random.randrange(65536)
    host, service, kind = "cyw-" + tag, "Board-" + tag, "_cyw-test._tcp"
    has = d.call("mdns name").words[:1] != ["USAGE"]
    if has:
        slot, full = announced(d, group, host, service, kind)
        questions(d, group, host, kind, full)
        if isinstance(group, Real):
            alone(d, host)
        changes(d, group, slot, full)
        taken(d, group, host)
    else:
        net.note("this board has no multicast DNS: only the receiver is measured")
    time.sleep(3)
    quiet = off_share(d, group, a.seconds)
    if quiet is not None:
        busy = off_share(d, group, a.seconds, question(host + ".local", A))
        net.note("receiver off: %.1f %% without questions, %.1f %% with one each second%s"
                 % (quiet, busy, "" if has else ", which it does not answer"))
    if has:
        group.heard()
        d.do("leave")
        found = records(group, 1, lambda f: (host + ".local", A) in f)
        net.ok("says goodbye when it leaves", (r := found.get((host + ".local", A))) and r.ttl == 0, found.get((host + ".local", A)))
    d.end()
    sys.exit(net.bad > 0)


if __name__ == "__main__":
    main()
