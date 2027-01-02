"""Access point, addons/ap:  python tests/ap.py PORT_A PORT_B [case ...]

Two boards with the program tests/net, built with CYW_NET_AP and CYW_NET_HTTP. A opens a network with a random name and
password, B joins it. Both stop at the end. The PC only sends commands over USB, except in the case `both`: there A also
joins the network of ~/.cyw43-test-wifi (name and password in two lines), and the PC has to be in it.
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

    def with_secret(d, command, name, password, limit=60):
        d.start(command, limit, name.encode() + b"\n" + password.encode() + b"\n")
        return d.finish()

    def stations(d):
        words = d.do("stations").words
        return dict(w.split("=") for w in words[1:])


class Pair:
    def __init__(p, a, b):
        p.a, p.b = a, b
        p.name, p.password = "cyw-test-" + secrets.token_hex(3), secrets.token_hex(12)

    def open(p, channel=0, portal=0, password=None):
        r = p.a.with_secret("ap %d %d" % (channel, portal), p.name, p.password if password is None else password)
        if not r.ok:
            raise Failed("ap: " + " ".join(r.words))
        return r

    def join(p, password=None, ms=30000):
        return p.b.with_secret("join %d" % ms, p.name, p.password if password is None else password, ms // 1000 + 35)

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
    good = 0
    for i in range(20):
        r = p.b.call("http_get http://%s/page%d" % (ME, i))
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


def proof(p):
    return {"40000": "WPA3", "80": "WPA2"}.get(p.b.do("proof").words[0], "something else")


def wait_up(p, limit=60):
    start = time.time()
    while not (up := p.b.values("info")["up"] == "1") and time.time() < start + limit:
        time.sleep(0.5)
    return up, "%.0f s" % (time.time() - start)


@case
def wpa3(p):
    "B takes WPA3 from a network that has only that, and from one that also has WPA2"
    key = lambda: hashlib.pbkdf2_hmac("sha1", p.password.encode(), p.name.encode(), 4096, 32).hex()
    for security, name in (WPA3, "only WPA3"), (MIXED, "WPA2 and WPA3"):
        secure(p, security)
        r = p.join()
        ok(name, r.ok and proof(p) == "WPA3" and answers(p), proof(p), "%.1f s" % (r.us / 1e6), *r.words)
        ok("A has it in its list", list(p.a.stations().values()) == [p.b.values("info")["ip"]])
        r = p.join("not " + p.password, 15000)
        ok("wrong password", not r.ok and r.words[0] == "EACCES", *r.words, "%.1f s" % (r.us / 1e6))
        ok("B is not in the list", p.a.stations() == {})
        r = p.join(key(), 15000)
        if security == WPA3:
            ok("a finished key is for WPA2", not r.ok and r.words[0] == "EOPNOTSUPP", *r.words, "%.1f s" % (r.us / 1e6))
        else:
            ok("finished key", r.ok and proof(p) == "WPA2" and answers(p), proof(p), *r.words)
        r = p.join()
        ok("right password", r.ok and proof(p) == "WPA3", "%.1f s" % (r.us / 1e6), *r.words)
        p.a.do("ap_stop")
        time.sleep(20)
        ok("B knows that the network is gone", p.b.values("info")["up"] == "0")
        p.open()
        up, after = wait_up(p)
        ok("B is back", up and proof(p) == "WPA3" and answers(p), after)
    secure(p, WPA2)


@case
def no_step_down(p):
    "B does not take WPA2 from a name that it has joined with WPA3"
    secure(p, MIXED)
    p.together()
    address = p.b.values("info")["ip"]
    to_a, to_b = datagrams(p, address)
    ok("datagrams get through both ways", to_a and to_b > 5, to_a, to_b)
    secure(p, WPA2, anew=False)
    start = time.time()
    for after in 0, 10, 20, 30, 45:
        time.sleep(max(0, start + after - time.time()))
        ok("B is out, look at %d s" % after, is_out(p, address) and proof(p) == "WPA3", "it asks for " + proof(p))
    r = p.join(ms=6000)
    ok("nor with another call", not r.ok and r.words[0] == "EOPNOTSUPP", *r.words)
    secure(p, WPA3, anew=False)
    r = p.join()
    ok("with WPA3 it does", r.ok and proof(p) == "WPA3", *r.words)
    for password in "", secrets.token_hex(32):
        r = p.a.with_secret("ap 0 0", p.name, password)
        ok("no network with WPA3 without the password itself", not r.ok and r.words[0] == "EINVAL", *r.words)
    secure(p, WPA2)


@case
def new_password(p):
    "A opens the same network with another password. The old one no longer lets anybody in"
    another_password(p)
    for security in WPA3, MIXED:
        secure(p, security)
        another_password(p)
    secure(p, WPA2)


def another_password(p):
    for how in "while the network is open", "after a stop":
        p.together()
        address = p.b.values("info")["ip"]
        old, p.password = p.password, secrets.token_hex(12)
        if how == "after a stop":
            p.a.do("ap_stop")
        p.open()
        ok("another password " + how + ": B is out", is_out(p, address))
        time.sleep(30)
        ok("B does not come back", is_out(p, address))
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
    up, after = wait_up(p)
    i = p.b.values("info")
    ok("B is back, same address", up and i["ip"] == ip, after, i["ip"])
    fd = p.a.open()
    r = p.a.call("connect %d %s %d" % (fd, ip, port), 40)
    ok("connection to the server of B", r.ok, *r.words)
    if r.ok:
        other, _ = p.b.accept(listener)
        for d, out, e, into in (p.a, fd, p.b, other), (p.b, other, p.a, fd):
            d.do("push %d 8 7 8" % out)
            ok("%s to %s" % (d.name, e.name), e.call("pull %d 8 7 8" % into).ok)


def comes_back(p):
    fd, _ = p.b.bound("udp")
    p.b.do("timeout %d r 20000" % fd)
    p.b.start("recvfrom %d 1472" % fd, 40)
    p.open()
    start = time.time()
    while not p.a.stations() and time.time() < start + 20:
        time.sleep(0.5)
    after = time.time() - start
    p.b.finish()
    p.b.close(fd)
    return p.a.stations() != {}, "%.0f s" % after


@case
def anew(p):
    "A begins its network anew within a second. B only waits for data, and still notices and comes back"
    for security, name in (WPA2, "WPA2"), (WPA3, "WPA3"), (MIXED, "WPA2 and WPA3"):
        secure(p, security)
        p.together()
        back, after = comes_back(p)
        ok(name, back and answers(p), after)
    secure(p, WPA2)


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


def datagrams(p, address):
    "How many of 5 datagrams get from B to A, and of 10 from A to B, half of them to everybody. address = the last one of B"
    a, port = p.a.bound("udp")
    b, b_port = p.b.bound("udp")
    p.a.do("option %d broadcast 1" % a)
    for d, fd in (p.a, a), (p.b, b):
        d.do("timeout %d r 500" % fd)
    to_a = to_b = 0
    for i in range(5):
        # without a network, or without an answer to the question for the address, sending fails
        p.b.call("sendto %d %s %d 100 %d" % (b, ME, port, i))
        to_a += p.a.call("recvfrom %d 1472" % a).ok
        for to in address, HERE + "255":
            p.a.call("sendto %d %s %d 100 %d" % (a, to, b_port, i))
            to_b += p.b.call("recvfrom %d 1472" % b).ok
    p.a.close(a)
    p.b.close(b)
    return to_a, to_b


def is_out(p, address):
    """A does not have B in its list, and no datagram gets through either way. B itself may still believe that it is in
    the network: A can begin anew without B noticing, so what B says is no proof"""
    return p.a.stations() == {} and datagrams(p, address) == (0, 0) and p.a.stations() == {}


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
    secure(p, WPA3)
    r = a.with_secret("ap 0 0", p.name, secrets.token_hex(12))
    ok("no other password for WPA3, it would end the connection of A", not r.ok and r.words[0] == "EBUSY", *r.words)
    ok("A is still in the other network", a.values("info")["up"] == "1")
    r = p.join()
    ok("the access point still has the first password", r.ok and proof(p) == "WPA3", *r.words)
    a.do("leave")
    secure(p, WPA2)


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
    parser.add_argument("--lease", type=int, default=120, help="CYW_NET_AP_LEASE_S of the build, default 120")
    a = parser.parse_args()
    if unknown := set(a.cases) - set(cases) - {"leases"}:
        parser.error("unknown cases: " + " ".join(sorted(unknown)))
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))  # so that `finally` closes the network
    p = Pair(Board("A", a.port_a), Board("B", a.port_b))
    try:
        r = p.open()
        ok("open", True, "%.1f s" % (r.us / 1e6))
        for name in a.cases or cases:
            print("--", name, flush=True)
            try:
                leases(p, a.lease) if name == "leases" else cases[name](p)
            except Failed as e:
                ok(name, False, e)
                secure(p, WPA2)  # the next case begins with the network that it expects
            for d in p.a, p.b:
                d.clean()
        for d in p.a, p.b:
            memory(d)
    except Lost as e:
        ok("still there", False, e)
    finally:
        for d, command in (p.b, "leave"), (p.a, "ap_stop"):
            if d.command:
                d.finish()
            d.do(command)
    print("ALL OK" if not net.bad else "%d FAILED" % net.bad)
    sys.exit(net.bad > 0)


if __name__ == "__main__":
    main()
