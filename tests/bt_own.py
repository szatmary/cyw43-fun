"""Bluetooth LE next to our own Wi-Fi firmware:  python tests/bt_own.py PORT PEER [part ...]    parts: alone antenna idle transfer
PORT has tests/net, built with -DCYW_NET_BARE=ON -DCYW_NET_TIGHT=ON -DCYW_NET_BLUETOOTH=ON, PEER tests/wifi_bt/peer: the
central, with BTstack on its Pico and the vendor's firmware. The PC is the peer for TCP, as in tests/net.py. Both radios
of the chip share one antenna, which Bluetooth has while the receiver of Wi-Fi is off.
  alone     no network is wanted: advertisements that the peer hears, a connection, pairing with a passkey, values
  antenna   how strong the peer hears the board while Wi-Fi searches a network that is not there, so that Wi-Fi has
            the antenna all the time, and while no network is wanted
  idle      joined and quiet: beacons that Wi-Fi hears and how long its receiver is off, without Bluetooth, with
            advertisements and with a connection that stays
  transfer  1 MB each way over TCP, in turns without Bluetooth and with a connection that the peer reads from all the time
Needs pyserial."""

import re, statistics, sys, threading, time
import serial
import net
from net import note, ok

BEACON_MS = 102.4  # the usual interval. Another one only changes the share of beacons that this prints


class Own(net.Board):
    """The board with our firmware. It does not join before a part wants it"""

    def __init__(d, port, wifi):
        net.Device.__init__(d)
        d.port, d.wifi = port, wifi
        d.open_port(port)
        note("board %(board)s, last reset by %(reset)s" % d.values("hello"))
        d.do("start")
        d.address = d.values("bt start 1")["address"]  # 1: it can show a passkey
        d.do("bt forget")
        d.radio()

    def events(d):
        return d.do("bt events").words

    def wait_event(d, name, seconds=20):
        end = time.time() + seconds
        while time.time() < end:
            for w in d.events():
                if w.startswith(name + ":"):
                    return w.split(":")[1:]
            time.sleep(0.1)
        raise net.Failed("no Bluetooth event '%s'" % name)

    def radio(d):
        """Since the last call: the share of the time the receiver was off, the share of the beacons that came, frames sent and lost"""
        v = {k: int(x) for k, x in d.values("radio").items() if x.lstrip("-").isdigit()}
        before, d.before = getattr(d, "before", v), v
        since = {k: v[k] - before[k] for k in ("off_ms", "beacons", "sent", "lost")}
        return 100 * since["off_ms"] / v["ms"], 100 * since["beacons"] / (v["ms"] / BEACON_MS), since | {"up": v["up"], "ms": v["ms"]}


class Peer:
    """tests/wifi_bt/peer: a line for each command, lines for what happens"""

    def __init__(p, port, address):
        p.s = serial.Serial(port, 115200, exclusive=True, timeout=0.05)
        p.text, p.at = "", 0
        p.send("@" + address)
        p.expect("device " + ":".join(re.findall("..", address.upper())))
        p.send("i2")  # a keyboard for the passkey
        p.expect("io 2")
        p.send("f")
        p.expect("forgotten")

    def send(p, line):
        p.at = len(p.text)
        p.s.write(line.encode() + b"\n")

    def expect(p, pattern, seconds=10):
        end = time.time() + seconds
        while True:
            p.text += p.s.read(4096).decode(errors="replace")
            if m := re.compile(pattern).search(p.text, p.at):
                p.at = m.end()
                return m
            if time.time() > end:
                raise net.Failed("peer: no %r in %r" % (pattern, p.text[p.at :][-300:]))

    def heard(p):
        """Advertisements and answers to its scan that came in 3 s. The board sends ten advertisements a second"""
        p.send("q")
        return int(p.expect(r"(\d+) advertisements")[1])

    def connect(p):
        """True = connected, and the characteristics are known. p.dbm: how strong the advertisement was"""
        p.send("c")
        p.dbm = int(p.expect(r"found \S+ signal (-?\d+)", 20)[1])
        if p.expect(r"connected, error 0x(..), interval (\d+), timeout (\d+)", 20)[1] != "00":
            return False
        return p.expect(r"characteristics 3, error 0x00|disconnected, reason 0x(..)")[0][0] == "c"

    def read(p):
        """Reads the value of the second characteristic, which the chip answers without its Pico. Seconds, or None"""
        t = time.time()
        p.send("r1")
        try:
            return time.time() - t if p.expect(r"done, error 0x(..)|disconnected|no such", 8)[1] == "00" else None
        except net.Failed:
            return None

    def disconnect(p):
        p.send("x")
        p.expect("disconnected")


def heard(p, times=4):
    return [p.heard() for _ in range(times)]


def connect(d, p, tries=3):
    for i in range(tries):
        if p.connect():
            d.wait_event("connected")
            return i
    raise net.Failed("%d connections were not established" % tries)


def alone(d, p):
    d.do("bt advertise 1")
    note("advertisements heard in 3 s:", *heard(p))
    ok("connected", True, "after %d tries without" % connect(d, p))
    p.send("r2")
    ok("a value for paired devices only is refused", p.expect(r"done, error 0x(..)")[1] in ("05", "0f"))
    p.send("p")
    passkey = d.wait_event("show")[2]
    p.expect("enter")
    p.send("k" + passkey)
    error, authenticated, _ = d.wait_event("paired")
    p.expect("paired, error 0x00")
    ok("paired with the passkey", error == "00" and authenticated == "1")
    p.send("w2hidden")
    ok("the value for paired devices is written", p.expect(r"done, error 0x(..)")[1] == "00")
    p.send("s1")
    p.expect("done, error 0x00")
    p.send("w0hello")
    end = time.time() + 5
    while "echoed=0" in d.events() and time.time() < end:
        pass
    ok("a value there and back", p.expect('notification 5 bytes "hello"'))
    times = reads(p, 20, 0)
    ok("20 values read", None not in times, "median %.0f ms" % (1000 * statistics.median(t for t in times if t)))
    p.disconnect()
    d.wait_event("disconnected")
    off, _, v = d.radio()
    ok("the receiver of Wi-Fi is off", off > 99 and not v["up"], "%.1f %% of %d s" % (off, v["ms"] / 1000))


def antenna(d, p):
    d.do("bt advertise 1")
    results = []
    for _ in range(2):  # in turns
        for wifi in (True, False):
            if wifi:
                d.start("join 2000", 40, net.credentials(d.wifi, b"no such network"))
                d.finish()  # it goes on searching
            else:
                d.do("leave")
            d.radio()
            counts, dbm = heard(p), []
            for _ in range(3):
                connect(d, p)
                dbm.append(p.dbm)
                p.disconnect()
                d.wait_event("disconnected")
            off, _, _ = d.radio()
            note("%-24s receiver off %5.1f %%, heard in 3 s:" % ("Wi-Fi searches:" if wifi else "no network is wanted:", off), *counts,
                 "signal", *dbm, "dBm")
            results.append(statistics.mean(dbm))
    d.do("leave")
    ok("the peer hears the board stronger when Bluetooth has the antenna", min(results[1::2]) > max(results[::2]),
       "by %.0f dB" % (statistics.mean(results[1::2]) - statistics.mean(results[::2])))


def quiet(d, seconds):
    d.radio()
    time.sleep(seconds)
    off, beacons, v = d.radio()
    note("%-16s receiver off %4.1f %%, beacons %5.1f %% (%d in %.0f s)" % ("no Bluetooth:", off, beacons, v["beacons"], v["ms"] / 1000))
    return beacons


def reads(p, count, pause):
    """Seconds for each value that the peer reads, None = not read"""
    times = []
    for _ in range(count):
        time.sleep(pause)
        times.append(p.read())
    return times


def idle(d, p):
    d.do("bt advertise 0")
    if d.values("info")["up"] == "0":
        d.attach()
    time.sleep(3)  # until it sleeps between the beacons
    shares = []
    for _ in range(2):  # in turns, as the air changes
        shares.append(quiet(d, 30))
        d.do("bt advertise 1")
        d.radio()
        counts = heard(p, 6)
        off, beacons, _ = d.radio()
        shares.append(beacons)
        note("%-16s receiver off %4.1f %%, beacons %5.1f %%, heard in 3 s:" % ("advertisements:", off, beacons), *counts)
        tries = connect(d, p)
        d.radio()
        times = reads(p, 60, 0.5)
        off, beacons, _ = d.radio()
        shares.append(beacons)
        good = [t for t in times if t]
        note("%-16s receiver off %4.1f %%, beacons %5.1f %%, %d of %d values read, median %.0f ms, longest %.0f ms, %d tries to connect "
             "failed, signal %d dBm" % ("a connection:", off, beacons, len(good), len(times), 1000 * statistics.median(good or [0]),
                                        1000 * max(good or [0]), tries, p.dbm))
        lost = any(w.startswith("disconnected:") for w in d.events())
        ok("the connection stayed for %d s" % (len(times) / 2), not lost and len(good) == len(times))
        if not lost:
            p.disconnect()
            d.wait_event("disconnected")
        d.do("bt advertise 0")
    ok("Wi-Fi hears 9 of 10 beacons in each state", min(shares) > 90, "least %.1f %%" % min(shares))


def megabyte(d):
    """KB/s from the device and to it"""
    fd, s = d.outgoing()
    d.start("push %d %d 7 8192" % (fd, net.MB), 60)
    t = time.perf_counter()
    got = net.read(s, net.MB)
    out = net.MB / 1024 / (time.perf_counter() - t)
    d.good()
    sent = net.go(s.sendall, net.pattern(8, net.MB))
    r = d.do("pull %d %d 8 8192" % (fd, net.MB), 60)
    sent.result()
    d.close(fd)
    s.close()
    ok("1 MB each way", got == net.pattern(7, net.MB), "%.0f KB/s from the board, %.0f to it" % (out, net.MB / 1024 / (r.us / 1e6)))
    return out, net.MB / 1024 / (r.us / 1e6)


def transfer(d, p):
    d.do("bt advertise 0")
    if d.values("info")["up"] == "0":
        d.attach()
    for _ in range(3):
        d.radio()
        megabyte(d)
        off, _, v = d.radio()
        note("no Bluetooth: receiver off %.1f %%, frames sent %d, lost %d" % (off, v["sent"], v["lost"]))
        d.do("bt advertise 1")
        connect(d, p)
        d.do("bt advertise 0")
        times, stop = [], threading.Event()

        def read_on():
            while not stop.is_set():
                times.extend(reads(p, 1, 0.2))

        reader = threading.Thread(target=read_on)
        d.radio()
        reader.start()
        try:
            megabyte(d)
        finally:
            stop.set()
            reader.join()
        off, _, v = d.radio()
        good = [t for t in times if t]
        lost = any(w.startswith("disconnected:") for w in d.events())
        note("a connection: receiver off %.1f %%, frames sent %d, lost %d, %d of %d values read, median %.0f ms, longest %.0f ms, "
             "signal %d dBm, connection %s" % (off, v["sent"], v["lost"], len(good), len(times), 1000 * statistics.median(good or [0]),
                                               1000 * max(good or [0]), p.dbm, "lost" if lost else "kept"))
        if not lost:
            p.disconnect()
            d.wait_event("disconnected")


PARTS = {"alone": alone, "antenna": antenna, "idle": idle, "transfer": transfer}


def main():
    if len(sys.argv) < 3 or set(sys.argv[3:]) - set(PARTS):
        sys.exit(__doc__)
    d = Own(sys.argv[1], "~/.cyw43-test-wifi")
    p = Peer(sys.argv[2], d.address)
    for name in sys.argv[3:] or PARTS:
        print("--", name, flush=True)
        try:
            PARTS[name](d, p)
        except net.Failed as e:
            ok(name, False, e)
            note("peer:", repr(p.text[-400:]))
            note("events:", *d.events())
            d.tell()
        d.clean()
    h = d.values("bt health")
    note("Bluetooth in the chip: " + " ".join("%s=%s" % i for i in h.items()))
    ok("no HCI packet was refused", h["hci_error"] == "0")
    d.end()
    print("ALL OK" if not net.bad else "%d FAILED" % net.bad)
    sys.exit(net.bad > 0)


if __name__ == "__main__":
    main()
