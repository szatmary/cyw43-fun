"""Access point, addons/ap:  python tests/ap.py PORT_A PORT_B [case ...]

Two boards with the program tests/net, built with CYW_NET_AP and CYW_NET_HTTP. A opens a network with a random name and
password, B joins it. Both stop at the end. The PC only sends commands over USB, except in the case `both`: there A also
joins the network of ~/.cyw43-test-wifi (name and password in two lines), and the PC has to be in it.
With our own firmware in A, in B, or in both (CYW_NET_BARE, CYW_NET_TIGHT), what it cannot do is left out: `both` and `moves` for A,
`without_password` for B. With the vendor's in A `wpa3` and `no_step_down` are left out. --third PORT_C: another board that joins, for the case `between`.
The case `leases` needs a build with a short CYW_NET_AP_LEASE_S, see --lease, and only runs when asked for."""

import argparse, hashlib, secrets, signal, socket, sys, time
import net
from net import Device, Failed, Lost, credentials, note, ok, speed

ME, HERE = "192.168.4.1", "192.168.4."
cases = {}


def case(f):
    cases[f.__name__] = f
    return f


class Board(Device):
    any = "0.0.0.0"

    def __init__(d, name, port):
        super().__init__()
        d.name, d.wifi = name, "~/.cyw43-test-wifi"
        d.open_port(port)
        state = d.values("hello")
        note("%s: board %s" % (name, state["board"]))
        if state["started"] == "0":
            d.do("start")
        d.bare = d.call("radio").ok  # our own firmware

    def restart(d):
        d.start("restart")
        d.s.close()
        d.fds.clear()
        end = time.time() + 60
        while True:
            time.sleep(1)
            try:
                d.open_port(d.s.port)
                break
            except (OSError, Lost):
                if time.time() > end:
                    raise
        d.do("start")

    def with_secret(d, command, name, password, limit=60):
        d.start(command, limit, name.encode() + b"\n" + password.encode() + b"\n")
        return d.finish()

    def stations(d):
        words = d.do("stations").words
        return dict(w.split("=") for w in words[1:])


class Pair:
    def __init__(p, a, b, c=None):
        p.a, p.b, p.c = a, b, c
        p.name, p.password = "cyw-test-" + secrets.token_hex(3), secrets.token_hex(12)

    def open(p, channel=0, portal=0, password=None):
        r = p.a.with_secret("ap %d %d" % (channel, portal), p.name, p.password if password is None else password)
        if not r.ok:
            raise Failed("ap: " + " ".join(r.words))
        return r

    def join(p, password=None, ms=30000, who=None):
        return (who or p.b).with_secret("join %d" % ms, p.name, p.password if password is None else password, ms // 1000 + 35)

    def together(p):
        """B is in the network of A"""
        if p.b.values("info")["up"] == "0":
            r = p.join()
            if not r.ok:
                raise Failed("join: " + " ".join(r.words))

    def wait_stations(p, count, limit=15):
        end = time.time() + limit
        while len(s := p.a.stations()) != count and time.time() < end:
            time.sleep(0.2)
        return s


@case
def join(p):
    "B gets an address by DHCP and A knows it"
    ok("nobody is there", p.a.stations() == {})
    r = p.join()
    i = p.b.values("info")
    ok("joined", r.ok and i["ip"] == HERE + "2" and i["mask"] == "255.255.255.0", "%.1f s" % (r.us / 1e6), *r.words, i["ip"])
    ok("no gateway without the portal", i["gateway"] == i["dns"] == "0.0.0.0", i["gateway"], i["dns"])
    ok("A has it in its list", list(p.a.stations().values()) == [i["ip"]])


@case
def tcp(p):
    "TCP in both directions, 1 MB each"
    p.together()
    joins = p.b.bare and p.b.values("radio")["joins"]
    for server, client, to in (p.a, p.b, ME), (p.b, p.a, p.b.values("info")["ip"]):
        listener, port = server.listener()
        fd = client.open()
        client.do("connect %d %s %d" % (fd, to, port))
        other, _ = server.accept(listener)
        for sender, out, receiver, into in (client, fd, server, other), (server, other, client, fd):
            receiver.start("pull %d 1048576 7 4096" % into, 60)
            sender.start("push %d 1048576 7 4096" % out, 60)
            r = receiver.finish()
            s = sender.finish()
            ok("%s to %s" % (sender.name, receiver.name), r.ok and s.ok, speed(1048576, r.us), *r.words)
        for d in client, server:
            d.clean()
    if p.b.bare:  # TCP would hide that it was thrown out
        ok("B stayed in the network", p.b.values("radio")["joins"] == joins)


@case
def udp(p, alone=True):
    "UDP echo, and broadcast in both directions. Not alone = A has also joined another network, where 255.255.255.255 goes"
    p.together()
    a, port = p.a.bound("udp")
    b, b_port = p.b.bound("udp")
    p.b.do("timeout %d r 1000" % b)
    for size in 1, 100, 1472:
        p.a.start("udp_echo %d 20 1500" % a, 60)
        good = 0
        for i in range(20):
            p.b.do("sendto %d %s %d %d %d" % (b, ME, port, size, i))
            good += p.b.call("recvfrom %d 1472" % b).ok
        ok("%d bytes there and back" % size, good == 20, "%d of 20" % good, *p.a.finish().words)
    p.a.do("timeout %d r 1000" % a)
    for sender, fd, receiver, into, at in (p.a, a, p.b, b, b_port), (p.b, b, p.a, a, port):
        sender.do("option %d broadcast 1" % fd)
        for to in [HERE + "255", "255.255.255.255"] if alone or sender is p.b else [HERE + "255"]:
            good = 0
            for i in range(10):
                sender.do("sendto %d %s %d 200 %d" % (fd, to, at, i))
                good += receiver.call("recvfrom %d 1472" % into).ok
            ok("%s to everybody, %s" % (sender.name, to), good >= 8, "%d of 10" % good)


@case
def http(p):
    "A is a web server for B"
    p.together()
    p.a.start("http_serve 80 20", 60)
    good, end = 0, time.time() + 5
    for i in range(20):
        r = p.b.call("http_get http://%s/page%d" % (ME, i))
        while not i and r.words == ["ECONNREFUSED"] and time.time() < end:  # A does not listen yet
            r = p.b.call("http_get http://%s/page0" % ME)
        good += r.ok and r.words == ["status=200", "page=/page%d" % i]
    r = p.a.finish()
    ok("20 pages", good == 20 and r.ok, good, *r.words)


@case
def wrong_password(p):
    "B is refused, then joins with the right one"
    p.b.do("leave")
    r = p.join("not " + p.password, 15000)
    ok("wrong password", not r.ok and r.words[0] == "EACCES", *r.words, "%.1f s" % (r.us / 1e6))
    ok("B is not in the list", p.a.stations() == {})
    r = p.join()
    ok("right password", r.ok, *r.words, "%.1f s" % (r.us / 1e6))
    r = p.join("not " + p.password, 15000)
    ok("wrong password while in the network", not r.ok and r.words[0] == "EACCES", *r.words)


@case
def leave(p):
    "A notices that B has left; it gets its address again"
    p.together()
    before = p.b.values("info")["ip"]
    p.b.do("leave")
    ok("gone", p.wait_stations(0) == {})
    p.together()
    ok("same address", p.b.values("info")["ip"] == before, before)
    ok("back", list(p.wait_stations(1).values()) == [before])


@case
def joins(p):
    "20 joins in a row"
    times, bad = [], []
    for i in range(20):
        p.b.do("leave")
        r = p.join()
        if r.ok:
            times.append(r.us / 1e6)
        else:
            bad.append(" ".join(r.words))
    ok("20 joins", not bad, "%.1f to %.1f s" % (min(times), max(times)), *bad)


@case
def without_password(p):
    "An open network"
    p.b.do("leave")
    p.open(password="")
    r = p.join(password="", ms=15000)
    i = p.b.values("info")
    ok("joined", r.ok and i["ip"] == HERE + "2", "%.1f s" % (r.us / 1e6), *r.words)
    if r.ok:
        ok("answers", answers(p))
        ok("A has it in its list", list(p.a.stations().values()) == [i["ip"]])
    p.a.clean()
    p.b.clean()
    p.b.do("leave")
    p.open()


WPA2, MIXED, WPA3 = range(3)  # of cyw_ap.h


def secure(p, security, anew=True):
    "A opens its network with this, under a new name if it is not to be the one that B knows"
    if anew:
        p.b.do("leave")
        p.name = "cyw-test-" + secrets.token_hex(3)
    p.a.do("ap_security %d" % security)
    p.open()


@case
def wpa3(p):
    "B joins a network with only WPA3, and one that also has WPA2"
    key = lambda: hashlib.pbkdf2_hmac("sha1", p.password.encode(), p.name.encode(), 4096, 32).hex()
    for security, name in (WPA3, "only WPA3"), (MIXED, "WPA2 and WPA3"):
        secure(p, security)
        r = p.join()
        ok(name, r.ok and answers(p), "%.1f s" % (r.us / 1e6), *r.words)
        ok("A has it in its list", list(p.a.stations().values()) == [p.b.values("info")["ip"]])
        r = p.join("not " + p.password, 15000)
        ok("wrong password", not r.ok and r.words[0] == "EACCES", *r.words, "%.1f s" % (r.us / 1e6))
        ok("B is not in the list", p.a.stations() == {})
        r = p.join(key(), 15000)  # only good for WPA2
        ok("finished key", r.ok and answers(p) if security == MIXED else not r.ok and r.words[0] == "EOPNOTSUPP", *r.words)
        r = p.join()
        ok("right password", r.ok and answers(p), "%.1f s" % (r.us / 1e6), *r.words)
        ok("asleep", hears(p) >= 9)
        if p.c:
            r = p.join(who=p.c)
            ok("C too", r.ok and len(p.wait_stations(2)) == 2, "%.1f s" % (r.us / 1e6), *r.words)
            p.c.do("leave")
            ok("C is gone", len(p.wait_stations(1)) == 1)
        p.a.clean()
        p.b.clean()
        p.b.restart()
        r = p.join()
        ok("B is back after a restart without a goodbye", r.ok and answers(p), "%.1f s" % (r.us / 1e6), *r.words)
        p.a.do("ap_stop")
        time.sleep(5)
        p.open()
        start = time.time()
        while p.b.values("info")["up"] == "0" and time.time() < start + 60:
            time.sleep(0.5)
        ok("B is back after A was away", p.b.values("info")["up"] == "1" and answers(p), "%.0f s" % (time.time() - start))
        p.a.clean()
        p.b.clean()
    for password in "", secrets.token_hex(32):
        r = p.a.with_secret("ap 0 0", p.name, password)
        ok("no network with WPA3 without the password itself", not r.ok and r.words[0] == "EINVAL", *r.words)
    secure(p, WPA2)


@case
def no_step_down(p):
    "B does not take WPA2 from a name that it has joined with WPA3"
    secure(p, MIXED)
    p.together()
    secure(p, WPA2, anew=False)
    time.sleep(30)
    ok("B stays out", p.b.values("info")["up"] == "0" and p.a.stations() == {})
    secure(p, WPA3, anew=False)
    r = p.join()
    ok("with WPA3 it comes", r.ok and answers(p), *r.words)
    secure(p, WPA2)


@case
def new_password(p):
    "A opens the same network with another password. The old one no longer lets anybody in"
    for how in "while the network is open", "after a stop":
        p.together()
        old, p.password = p.password, secrets.token_hex(12)
        if how == "after a stop":
            p.a.do("ap_stop")
        p.open()
        # B was in the network. It may not have noticed, and tries to come back with the old one when it has
        ok("another password " + how + ": B is out", p.a.stations() == {} and not answers(p))
        p.a.clean()
        p.b.clean()
        time.sleep(30)
        ok("B does not come back", p.b.values("info")["up"] == "0" and p.a.stations() == {})
        r = p.join(old, 15000)
        ok("old password", not r.ok and r.words[0] == "EACCES", *r.words, "%.1f s" % (r.us / 1e6))
        r = p.join()
        ok("new password", r.ok and answers(p), *r.words, "%.1f s" % (r.us / 1e6))


@case
def finished_key(p):
    "64 hexadecimal digits instead of the password, on either side"
    key = hashlib.pbkdf2_hmac("sha1", p.password.encode(), p.name.encode(), 4096, 32).hex()
    for side, network, device in ("B", p.password, key), ("A", key, p.password), ("both", key.upper(), key):
        p.b.do("leave")
        p.open(password=network)
        r = p.join(password=device)
        ok("key for " + side, r.ok and answers(p), "%.1f s" % (r.us / 1e6), *r.words)
        p.a.clean()
        p.b.clean()
    for r in p.join(password=key[:-1] + "g"), p.a.with_secret("ap 0 0", p.name, key[:-1] + "g"):
        ok("64 characters that are no key", not r.ok and r.words[0] == "EINVAL", *r.words)
    p.b.do("leave")
    p.open()


@case
def away(p):
    "A goes away for 20 s. B comes back on its own, and its TCP server still works"
    p.together()
    ip = p.b.values("info")["ip"]
    listener, port = p.b.listener()
    p.a.do("ap_stop")
    time.sleep(20)
    ok("B knows that the network is gone", p.b.values("info")["up"] == "0")
    p.open()
    start = time.time()
    while p.b.values("info")["up"] == "0" and time.time() < start + 60:
        time.sleep(0.5)
    i = p.b.values("info")
    ok("B is back, same address", i["up"] == "1" and i["ip"] == ip, "%.0f s" % (time.time() - start), i["ip"])
    fd = p.a.open()
    r = p.a.call("connect %d %s %d" % (fd, ip, port), 40)
    ok("connection to the server of B", r.ok, *r.words)
    if r.ok:
        other, _ = p.b.accept(listener)
        for d, out, e, into in (p.a, fd, p.b, other), (p.b, other, p.a, fd):
            d.do("push %d 8 7 8" % out)
            ok("%s to %s" % (d.name, e.name), e.call("pull %d 8 7 8" % into).ok)


@case
def again(p):
    "A closes its network and opens it again, with the portal and another address"
    p.together()
    p.a.do("ap_stop")
    r = p.join(ms=6000)
    ok("closed", not r.ok, *r.words)
    p.a.do("ap_address 10.9.8.1 255.255.0.0")
    p.open(portal=1)
    r = p.join()
    i = p.b.values("info")
    ok("other address", i["ip"] == "10.9.0.1" and i["mask"] == "255.255.0.0" and i["gateway"] == i["dns"] == "10.9.8.1",
       *r.words, i["ip"], i["gateway"])
    for name in "example.com", "captive.apple.com":
        ok(name, p.b.do("resolve " + name).words == ["10.9.8.1"])
    p.a.do("ap_stop")
    p.a.do("ap_address %s 255.255.255.0" % ME)
    p.open()


@case
def alone(p):
    "The chip gives addresses and answers names while the Pico of A does nothing"
    p.b.do("leave")
    p.open(portal=1)
    p.a.start("hold 20000", 40)
    r = p.join(ms=15000)
    ok("joined", r.ok, "%.1f s" % (r.us / 1e6), *r.words)
    r = p.b.call("resolve alone.example.com")
    ok("name", r.words == [ME], *r.words)
    ok("A was still at it", not p.a.s.in_waiting)
    p.a.good()
    ok("A has it in its list", len(p.wait_stations(1)) == 1)
    p.open()


@case
def asleep(p):
    "B is silent and sleeps, and what A sends to it, or to everybody, waits for it"
    p.together()
    a, _ = p.a.bound("udp")
    b, port = p.b.bound("udp")
    p.a.do("option %d broadcast 1" % a)
    p.b.do("timeout %d r 1500" % b)
    for to in p.b.values("info")["ip"], HERE + "255":
        good = 0
        for i in range(10):
            time.sleep(0.5)
            for part in range(3):  # they follow each other, and all of them come after one beacon
                p.a.do("sendto %d %s %d 200 %d" % (a, to, port, i))
            good += sum(p.b.call("recvfrom %d 1472" % b).ok for part in range(3))
        ok("to " + to, good >= (27 if to.endswith("255") else 30), "%d of 30" % good)


@case
def vanishes(p):
    "B restarts without a goodbye. A goes on, notices it within 75 s, and lets B in again"
    p.together()
    p.b.restart()
    start = time.time()
    ok("A does not know it yet", len(p.a.stations()) == 1)
    ok("A notices", p.wait_stations(0, 75) == {}, "%.0f s" % (time.time() - start))
    p.together()
    p.b.restart()
    r = p.join()
    ok("B is back before A has noticed", r.ok and answers(p), *r.words)


@case
def between(p):
    "B and C, both in the network of A, talk to each other"
    p.together()
    r = p.join(who=p.c)
    ok("C joined", r.ok and len(p.wait_stations(2)) == 2, *r.words)
    for server, client in (p.b, p.c), (p.c, p.b):
        listener, port = server.listener()
        fd = client.open()
        client.do("connect %d %s %d" % (fd, server.values("info")["ip"], port))
        other, _ = server.accept(listener)
        server.start("pull %d 262144 7 4096" % other, 60)
        client.start("push %d 262144 7 4096" % fd, 60)
        r = server.finish()
        s = client.finish()
        ok("%s to %s" % (client.name, server.name), r.ok and s.ok, speed(262144, r.us), *r.words)
    c, port = p.c.bound("udp")
    b, _ = p.b.bound("udp")
    p.c.do("timeout %d r 1000" % c)
    p.b.do("option %d broadcast 1" % b)
    good = 0
    for i in range(10):
        p.b.do("sendto %d %s %d 200 %d" % (b, HERE + "255", port, i))
        good += p.c.call("recvfrom %d 1472" % c).ok
    ok("B to everybody, C hears", good >= 8, "%d of 10" % good)
    p.c.do("leave")
    ok("C is gone", len(p.wait_stations(1)) == 1)


def left_out(p):
    """Names of cases that these boards cannot run"""
    out = {"both", "moves"} if p.a.bare else set()
    out |= {"without_password"} if p.b.bare else {"no_step_down"}
    out |= set() if p.a.bare else {"wpa3", "no_step_down"}
    return out | (set() if p.c else {"between"})


def join_home(p):
    a = p.a
    a.start("join", 100, credentials(a.wifi))
    r = a.finish()
    if not r.ok:
        raise Failed("A did not join: " + " ".join(r.words))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        a.ip = a.values("info")["ip"]
        s.connect((a.ip, 9))  # sends nothing, only looks for the way
        a.pc = s.getsockname()[0]


def answers(p):
    "B gets answers from A, in TCP"
    listener, port = p.a.listener()
    fd = p.b.open()
    r = p.b.call("connect %d %s %d" % (fd, ME, port), 40)
    return r.ok


def hears(p):
    "How many of 10 datagrams of A arrive at B, which is silent and mostly asleep"
    a, _ = p.a.bound("udp")
    b, port = p.b.bound("udp")
    p.b.do("timeout %d r 1500" % b)
    ip, good = p.b.values("info")["ip"], 0
    time.sleep(1)
    for i in range(10):
        p.a.do("sendto %d %s %d 200 %d" % (a, ip, port, i))
        good += p.b.call("recvfrom %d 1472" % b).ok
        time.sleep(0.3)
    p.a.close(a)
    p.b.close(b)
    return good


@case
def moves(p):
    "A goes from one network to another 10 times, and B joins after each"
    bad, heard = [], 0
    for i in range(10):
        p.a.do("leave")
        join_home(p)
        p.b.do("leave")
        r = p.join(ms=10000)
        if r.ok:
            heard += hears(p)
        else:
            bad.append(" ".join(r.words))
    ok("10 joins", not bad, *bad)
    ok("B hears A", heard >= 95, "%d of 100" % heard)
    p.a.do("leave")


@case
def both(p):
    "A joins another network while it has its own"
    a = p.a
    for channel in 1, 11, 0:  # two of them are certainly not that of the other network, 0 is
        if not channel:
            join_home(p)
        p.b.do("leave")
        p.open(channel)
        p.together()
        a.do("leave")
        listener, port = a.listener()
        fd = p.b.open()
        p.b.do("connect %d %s %d" % (fd, ME, port))
        other, _ = a.accept(listener)
        join_home(p)
        heard = hears(p)
        ok("channel %d: B still hears A" % channel, heard >= 9, "%d of 10" % heard)
        for d, out, e, into in (a, other, p.b, fd), (p.b, fd, a, other):
            d.do("push %d 8 7 8" % out)
            ok("the connection goes on, %s to %s" % (d.name, e.name), e.call("pull %d 8 7 8" % into).ok)
        a.clean()
        p.b.clean()
        a.do("leave")
    join_home(p)
    fd, s = a.incoming()
    p.open()
    p.join()
    listener, port = a.listener()
    other = p.b.open()
    p.b.do("connect %d %s %d" % (other, ME, port))
    mine, _ = a.accept(listener)
    for n in range(5):
        s.sendall(b"12345678")
        p.b.do("push %d 8 7 8" % other)
        a.do("recv %d 8" % fd)
        a.do("pull %d 8 7 8" % mine)
    ok("connections in both networks at once", True)
    a.do("push %d 8 7 8" % fd)
    s.settimeout(5)
    ok("the one from before the access point started too", len(s.recv(8)) > 0)
    ok("A finds names", a.call("resolve example.com").ok)
    a.clean()
    p.b.clean()
    udp(p, alone=False)
    a.do("leave")


def leases(p, lease):
    "B renews its address for three times the lease"
    p.together()
    ip = p.b.values("info")["ip"]
    end, lost = time.time() + 3 * lease, 0
    while time.time() < end:
        lost += list(p.a.stations().values()) != [ip] or p.b.values("info")["ip"] != ip
        time.sleep(1)
    ok("%d s" % (3 * lease), not lost, "%d times without" % lost)


def memory(d):
    m = d.values("memory")
    note(d.name, *("%s=%s" % (k, m[k]) for k in ("chip", "chip_stack", "no_room", "no_send", "lwip_assert")))
    ok("%s: nothing wrong inside" % d.name, m["lwip_assert"] == "0")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("port_a")
    parser.add_argument("port_b")
    parser.add_argument("cases", nargs="*")
    parser.add_argument("--third", metavar="PORT_C")
    parser.add_argument("--lease", type=int, default=120, help="CYW_NET_AP_LEASE_S of the build, default 120")
    a = parser.parse_args()
    if unknown := set(a.cases) - set(cases) - {"leases"}:
        parser.error("unknown cases: " + " ".join(sorted(unknown)))
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))  # so that `finally` closes the network
    p = Pair(Board("A", a.port_a), Board("B", a.port_b), a.third and Board("C", a.third))
    out = left_out(p)
    if wrong := out & set(a.cases):
        parser.error("not with these boards: " + " ".join(sorted(wrong)))
    if out and not a.cases:
        note("left out:", *sorted(out))
    boards = [d for d in (p.a, p.b, p.c) if d]
    try:
        r = p.open()
        ok("open", True, "%.1f s" % (r.us / 1e6))
        for name in a.cases or [c for c in cases if c not in out]:
            print("--", name, flush=True)
            try:
                leases(p, a.lease) if name == "leases" else cases[name](p)
            except Failed as e:
                ok(name, False, e)
            for d in boards:
                d.clean()
        for d in boards:
            memory(d)
    except Lost as e:
        ok("still there", False, e)
    finally:
        for d in reversed(boards):
            if d.command:
                d.finish()
            d.do("leave" if d is not p.a else "ap_stop")
    print("ALL OK" if not net.bad else "%d FAILED" % net.bad)
    sys.exit(net.bad > 0)


if __name__ == "__main__":
    main()
