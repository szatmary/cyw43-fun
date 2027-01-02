"""Tests multicast DNS of addons/mdns with lwIP and with our own TCP/IP on this PC, without a board: python tests/mdns_native.py.

Needs a C compiler with AddressSanitizer, and PICO_SDK_PATH for lwIP."""

from collections import namedtuple
import os
from pathlib import Path
import random
import socket
import struct
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
LWIP = Path(os.environ.get("PICO_SDK_PATH", "")) / "lib/lwip/src"
A, PTR, TXT, SRV, ANY = 1, 12, 16, 33, 255
ME, OTHER, GROUP = "10.0.0.1", "10.0.0.2", "224.0.0.251"
NO_HOST, ARGUMENT, FULL = -4, -3, -2


def setUpModule():
    global folder, programs
    folder = tempfile.TemporaryDirectory()
    programs = {stack: Path(folder.name) / f"mdns_{stack}" for stack in ("lwip", "tip")}
    lwip = [LWIP / f"core/{f}.c" for f in ("init", "def", "dns", "inet_chksum", "ip", "mem", "memp", "netif", "pbuf",
            "tcp", "tcp_in", "tcp_out", "timeouts", "udp", "ipv4/dhcp", "ipv4/etharp", "ipv4/icmp", "ipv4/igmp",
            "ipv4/ip4", "ipv4/ip4_addr")] + [LWIP / "netif/ethernet.c"]
    tip = [ROOT / f"firmware/ip/{f}.c" for f in ("dns", "ip", "pool", "tcp")]
    common = ["cc", "-std=gnu11", "-g", "-O1", "-Wall", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
              "-DCYW_NET_MDNS=1", f"-I{ROOT / 'pico/sockets'}", f"-I{ROOT / 'addons/mdns'}", ROOT / "tests/mdns/main.c",
              ROOT / "addons/mdns/mdns.c"]
    subprocess.run([*common, "-Wno-macro-redefined", "-Wno-address", f"-I{ROOT / 'tests/mdns'}", f"-I{ROOT / 'firmware/lwip'}",
                    f"-I{LWIP / 'include'}", ROOT / "tests/mdns/lwip.c", ROOT / "addons/mdns/chip/mdns_lwip.c", *lwip,
                    "-o", programs["lwip"]], check=True)
    subprocess.run([*common, "-Wno-unused-function", "-DTIP_ASKERS=2", f"-I{ROOT / 'firmware/ip'}", ROOT / "tests/mdns/tip.c",
                    ROOT / "addons/mdns/chip/mdns_tight.c", *tip, "-o", programs["tip"]], check=True)


def tearDownModule():
    folder.cleanup()


# ---- The other side: DNS packets ----------------------------------------------------------------

Record = namedtuple("Record", "name type ttl data flush")
Packet = namedtuple("Packet", "to port ttl id flags questions answers authority additional")


def encode(name):
    return b"".join(bytes([len(p)]) + p for p in (x.encode() for x in name.split("."))) + b"\0" if name else b"\0"


def decode(b, at):
    parts, end = [], None
    while b[at]:
        if b[at] >= 0xC0:
            end = end or at + 2
            at = (b[at] & 63) << 8 | b[at + 1]
        else:
            parts.append(b[at + 1:at + 1 + b[at]].decode())
            at += 1 + b[at]
    return ".".join(parts), end or at + 1


Message = namedtuple("Message", "id flags questions answers authority additional")


def message(b):
    """The DNS message in a datagram"""
    id, flags, *counts = struct.unpack(">6H", b[:12])
    at, sections, questions = 12, [], []
    for _ in range(counts[0]):
        name, at = decode(b, at)
        questions.append((name, int.from_bytes(b[at:at + 2], "big")))
        at += 4
    for n in counts[1:]:
        records = []
        for _ in range(n):
            name, at = decode(b, at)
            type, cls, ttl, size = struct.unpack(">HHIH", b[at:at + 10])
            at += 10
            d = b[at:at + size]
            if type == PTR:
                d = decode(b, at)[0]
            elif type == SRV:
                d = int.from_bytes(d[4:6], "big"), decode(b, at + 6)[0]
            elif type == A:
                d = socket.inet_ntoa(d)
            elif type == TXT:
                items = []
                while d:
                    items.append(d[1:1 + d[0]].decode())
                    d = d[1 + d[0]:]
                d = items
            records.append(Record(name, type, ttl, d, bool(cls & 0x8000)))
            at += size
        sections.append(records)
    assert at == len(b), "bytes behind the last record"
    return Message(id, flags, questions, *sections)


def parse(frame):
    """A frame with UDP, or None"""
    if frame[12:14] != b"\x08\0" or frame[23] != 17:
        return None
    m = message(frame[42:14 + int.from_bytes(frame[16:18], "big")])
    return Packet(socket.inet_ntoa(frame[30:34]), int.from_bytes(frame[36:38], "big"), frame[22], *m)


def checksum(b):
    s = sum(struct.unpack(f">{len(b) // 2}H", b))
    s = (s & 0xFFFF) + (s >> 16)
    return ~(s + (s >> 16)) & 0xFFFF


def udp(data, to=GROUP, port=5353, from_port=5353):
    u = struct.pack(">4H", from_port, port, 8 + len(data), 0) + data
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(u), 1, 0, 255, 17, 0, socket.inet_aton(OTHER),
                     socket.inet_aton(to))
    ip = ip[:10] + checksum(ip).to_bytes(2, "big") + ip[12:]
    return (b"\1\0\x5e\0\0\xfb" if to == GROUP else b"\2\0\0\0\0\1") + b"\2\0\0\0\0\2\x08\0" + ip + u


def question(name, type, id=0):
    return struct.pack(">6H", id, 0, 1, 0, 0, 0) + encode(name) + struct.pack(">HH", type, 1)


def answer(name, type, data, id=0, ttl=120, asked=b""):
    return (struct.pack(">6H", id, 0x8400, bool(asked), 1, 0, 0) + asked + encode(name) + struct.pack(">HHIH", type, 1 if asked else 0x8001, ttl, len(data))
            + data)


def address(ip):
    return socket.inet_aton(ip)


ARP = (b"\2\0\0\0\0\1\2\0\0\0\0\2\x08\x06\0\1\x08\0\6\4\0\2\2\0\0\0\0\2" + address(OTHER) + b"\2\0\0\0\0\1" +
       address(ME))  # where the other side is


class Device:
    def __init__(self, stack):
        self.p = subprocess.Popen([programs[stack]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  text=True)
        self.frames, self.lines = [], []

    def do(self, *words):
        self.p.stdin.write("\t".join(map(str, words)) + "\n")
        self.p.stdin.flush()
        while True:
            l = self.p.stdout.readline()
            if not l:
                raise AssertionError("it has ended: " + self.p.stderr.read())
            kind, _, rest = l.rstrip("\n").partition(" ")
            if kind == "ok":
                return int(rest)
            if kind == "frame":
                self.frames.append(bytes.fromhex(rest))
            else:
                self.lines.append((kind, rest))

    def packets(self, wait=0):
        """What it has sent since the last call"""
        if wait:
            self.do("wait", wait)
        frames, self.frames = self.frames, []
        return [p for p in map(parse, frames) if p]

    def receive(self, data, **where):
        self.do("frame", udp(data, **where).hex())

    def name(self):
        self.do("name")
        return self.lines.pop()[1]

    def end(self):
        self.p.stdin.close()
        error = self.p.stderr.read()
        assert self.p.wait() == 0, error
        self.p.stdout.close()
        self.p.stderr.close()


class Mdns:
    def setUp(self):
        self.d = Device(self.stack)

    def tearDown(self):
        self.d.end()

    def lamp(self):
        d = self.d
        self.assertEqual(d.do("host", "lamp"), 0)
        self.assertEqual(d.do("add", "My lamp", "_hap._tcp", 5001, "sf=1", "c#=1"), 0)
        d.do("address", ME)
        d.packets(10000)

    def records(self, packet):
        return {(r.name, r.type): r for r in packet.answers + packet.additional}

    def test_start(self):
        d = self.d
        self.assertEqual(d.do("add", "x", "_http._tcp", 80), NO_HOST)
        d.do("host", "lamp")
        d.do("add", "My lamp", "_hap._tcp", 5001, "sf=1", "c#=1")
        self.assertEqual(d.packets(5000), [])  # no address
        d.do("address", ME)
        all = d.packets(10000)
        probes, announced = all[:6], all[6:]
        for p in probes:
            self.assertFalse(p.answers)
        self.assertEqual([p.questions for p in probes[:2]], [[("My lamp._hap._tcp.local", ANY)], [("lamp.local", ANY)]])
        self.assertEqual([[(r.name, r.type, r.data) for r in p.authority] for p in probes[:2]],
                         [[("My lamp._hap._tcp.local", SRV, (5001, "lamp.local"))], [("lamp.local", A, ME)]])
        self.assertEqual(len(announced), 6)
        for p in all:
            self.assertEqual((p.to, p.port, p.ttl), (GROUP, 5353, 255))
        for p in announced[::2]:
            r = self.records(p)
            self.assertEqual(r["lamp.local", A].data, ME)
            self.assertEqual(r["_hap._tcp.local", PTR].data, "My lamp._hap._tcp.local")
            self.assertEqual(r["My lamp._hap._tcp.local", SRV].data, (5001, "lamp.local"))
            self.assertEqual(r["My lamp._hap._tcp.local", TXT].data, ["sf=1", "c#=1"])
            self.assertTrue(r["lamp.local", A].flush)
            self.assertFalse(r["_hap._tcp.local", PTR].flush)
        self.assertEqual(d.name(), "lamp")

    def test_questions(self):
        self.lamp()
        for name, type, data in (("_hap._tcp.local", PTR, "My lamp._hap._tcp.local"),
                                 ("My lamp._hap._tcp.local", SRV, (5001, "lamp.local")),
                                 ("my LAMP._hap._tcp.local", TXT, ["sf=1", "c#=1"]),
                                 ("lamp.local", A, ME),
                                 ("_services._dns-sd._udp.local", PTR, "_hap._tcp.local")):
            self.d.do("wait", 2000)
            self.d.packets()
            self.d.receive(question(name, type))
            [p] = self.d.packets(500)
            self.assertEqual([r.data for r in p.answers], [data], name)
            self.assertEqual(p.to, GROUP)
        for name, type in (("other.local", A), ("_http._tcp.local", PTR), ("Lamp._hap._tcp.local", SRV)):
            self.d.receive(question(name, type))
            self.assertEqual(self.d.packets(2000), [], name)

    def test_simple_resolver(self):  # asks from another port and wants the answer there
        self.lamp()
        self.d.do("frame", ARP.hex())
        self.d.receive(question("lamp.local", A, id=77), from_port=40000)
        [p] = self.d.packets(500)
        self.assertEqual((p.to, p.port, p.id, p.answers[0].data), (OTHER, 40000, 77, ME))

    def test_new_text(self):
        self.lamp()
        self.assertEqual(self.d.do("txt", 0, "sf=0"), 0)
        all = self.d.packets(5000)
        self.assertEqual(len(all), 6)
        for p in all[::2]:
            r = self.records(p)["My lamp._hap._tcp.local", TXT]
            self.assertEqual((r.data, r.flush), (["sf=0"], True))
        self.d.do("txt", 0)
        self.assertEqual(self.records(self.d.packets(3000)[0])["My lamp._hap._tcp.local", TXT].data, [""])

    def test_host_conflict(self):
        d = self.d
        d.do("host", "lamp")
        d.do("address", ME)
        for taken in ("lamp", "lamp-2"):
            while not any(p.questions[0][0] == taken + ".local" for p in d.packets(50)):
                pass
            d.receive(answer(taken + ".local", A, address(OTHER)))
        self.assertEqual(d.name(), "")
        last = d.packets(10000)[-1]
        self.assertEqual(self.records(last)["lamp-3.local", A].data, ME)
        self.assertEqual(d.name(), "lamp-3")
        d.receive(answer("lamp-3.local", A, address(OTHER)))  # later, when both are in the network
        while not (probe := d.packets(20)):
            pass
        self.assertEqual(probe[0].questions[0][0], "lamp-3.local")
        d.receive(answer("lamp-3.local", A, address(OTHER)))
        d.packets(10000)
        self.assertEqual(d.name(), "lamp-4")

    def test_service_conflict(self):
        d = self.d
        long = "x" * 58 + "\u00e4\u00e4"  # 62 bytes
        d.do("host", "lamp")
        d.do("add", long, "_hap._tcp", 5001)
        d.do("address", ME)
        while not d.packets(20):
            pass
        d.receive(answer(long + "._hap._tcp.local", SRV, struct.pack(">3H", 0, 0, 1) + encode("other.local")))
        last = d.packets(10000)[-2]
        name = "x" * 58 + " (2)._hap._tcp.local"
        self.assertEqual(self.records(last)[name, SRV].data, (5001, "lamp.local"))
        self.assertEqual(d.name(), "lamp")
        d.do("goodbye")
        self.assertEqual(self.records(d.packets()[0])[name, SRV].ttl, 0)

    def test_goodbye(self):
        self.lamp()
        self.d.do("goodbye")
        all = [r for p in self.d.packets() for r in p.answers]
        self.assertEqual(len(all), 4)
        self.assertEqual({(r.name, r.type, str(r.data)) for r in all}, {
            ("_hap._tcp.local", PTR, "My lamp._hap._tcp.local"), ("My lamp._hap._tcp.local", SRV, "(5001, 'lamp.local')"),
            ("My lamp._hap._tcp.local", TXT, "['sf=1', 'c#=1']"), ("lamp.local", A, ME)})
        self.assertEqual({r.ttl for r in all}, {0})
        self.d.do("address", "0.0.0.0")
        self.d.do("goodbye")
        self.assertEqual(self.d.packets(5000), [])
        self.d.do("address", OTHER)
        self.assertEqual(self.records(self.d.packets(10000)[-1])["lamp.local", A].data, OTHER)

    def test_remove(self):
        self.lamp()
        self.assertEqual(self.d.do("add", "Web", "_http._tcp", 80), 1)
        self.d.packets(10000)
        self.d.do("remove", 0)
        [p] = self.d.packets()
        self.assertEqual({(r.name, r.ttl) for r in p.answers}, {("_hap._tcp.local", 0), ("My lamp._hap._tcp.local", 0)})
        self.d.receive(question("_hap._tcp.local", PTR))
        self.assertEqual(self.d.packets(2000), [])
        self.d.receive(question("_http._tcp.local", PTR))
        self.assertEqual(self.d.packets(2000)[0].answers[0].data, "Web._http._tcp.local")
        self.assertEqual(self.d.do("add", "Again", "_hap._tcp", 1), 0)

    def test_new_name(self):
        self.lamp()
        self.d.do("host", "light")
        self.assertEqual({r.ttl for p in self.d.packets() for r in p.answers}, {0})
        last = self.d.packets(10000)[-2]
        self.assertEqual(self.records(last)["light.local", A].data, ME)
        self.assertEqual(self.records(last)["My lamp._hap._tcp.local", SRV].data, (5001, "light.local"))

    def test_largest(self):
        d = self.d
        d.do("host", "h" * 63)
        text = ["k=" + "v" * 200, "j=" + "v" * 49]
        for i in range(3):
            self.assertEqual(d.do("add", str(i) + "n" * 62, "_" + "t" * 15 + str(i) + "._tcp", 80, *text), i)
        self.assertEqual(d.lines, [])
        self.assertEqual(d.do("add", "n", "_http._tcp", 80), FULL)
        d.do("address", ME)
        last = d.packets(10000)[-4:-1]
        self.assertEqual([r.data for p in last for r in p.answers if r.type == TXT], [text] * 3)
        d.do("goodbye")
        self.assertEqual(len(d.packets()), 4)

    def test_arguments(self):
        d = self.d
        for name in ("", "a.b", "x" * 64):
            self.assertEqual(d.do("host", name), ARGUMENT)
        d.do("host", "lamp")
        for s in (("", "_http._tcp", 80), ("x" * 64, "_http._tcp", 80), ("n", "_http", 80), ("n", "_http._sctp", 80),
                  ("n", "_http._tcp.local", 80), ("n", "_http._tcp", 0)):
            self.assertEqual(d.do("add", *s), ARGUMENT, s)
        d.do("add", "n", "_http._tcp", 80)
        for raw in ((3, 3), (3, 64), (1, 255), (255, 255), (256, 255), (65535, 0)):
            self.assertEqual(d.do("raw", *raw), ARGUMENT, raw)
        self.assertEqual(d.do("txt", 1), ARGUMENT)
        d.do("remove", 7)

    def test_resolve(self):
        d = self.d
        d.do("address", ME)
        d.do("resolve", "printer.local")
        p = [p for p in d.packets(1000) if p.questions == [("printer.local", A)]][0]
        self.assertEqual((p.to, p.port), (GROUP, 5353))
        self.assertEqual(d.lines, [])
        frame = [f for f in self.frames_of(d, "two.local") if parse(f)][0]
        port = int.from_bytes(frame[34:36], "big")
        d.receive(answer("two.local", A, address("10.0.0.9"), id=parse(frame).id,
                         asked=question("two.local", A)[12:]), to=ME, port=port)
        self.assertIn(("found", "two.local 10.0.0.9"), d.lines)
        d.do("wait", 20000)
        self.assertIn(("found", "printer.local -"), d.lines)

    def frames_of(self, d, name):
        d.frames.clear()
        d.do("resolve", name)
        d.do("wait", 1000)
        return [f for f in d.frames if (p := parse(f)) and p.questions == [(name, A)]]

    def test_known_answers(self):
        self.lamp()
        ask = question("_hap._tcp.local", PTR)
        known = encode("_hap._tcp.local") + struct.pack(">HHIH", PTR, 1, 3000, 25) + encode("My lamp._hap._tcp.local")
        self.d.receive(ask[:7] + b"\1" + ask[8:] + known)
        self.assertEqual(self.d.packets(3000), [])
        old = known.replace(struct.pack(">I", 3000), struct.pack(">I", 2000))
        self.d.receive(ask[:7] + b"\1" + ask[8:] + old)
        self.assertEqual(len(self.d.packets(3000)), 1)
        self.d.receive(ask[:2] + b"\2" + ask[3:])  # what it knows comes in a second packet
        self.assertEqual(self.d.packets(300), [])
        self.d.receive(struct.pack(">6H", 0, 0, 0, 1, 0, 0) + known)
        self.assertEqual(self.d.packets(3000), [])
        self.d.receive(ask[:2] + b"\2" + ask[3:])
        self.assertEqual(len(self.d.packets(3000)), 1)

    def test_known_answers_again_and_again(self):
        """Each time the answer is due, and then not any more. That must not leave a timer each time: there are only a few"""
        self.lamp()
        data = encode("My lamp._hap._tcp.local")
        known = (struct.pack(">6H", 0, 0, 1, 1, 0, 0) + encode("_hap._tcp.local") + struct.pack(">HH", PTR, 1) +
                 encode("_hap._tcp.local") + struct.pack(">HHIH", PTR, 1, 4500, len(data)) + data)
        for _ in range(20):
            self.d.receive(question("_hap._tcp.local", PTR))
            self.d.receive(known)
        self.assertEqual(self.d.packets(3000), [])
        self.d.receive(question("_hap._tcp.local", PTR))
        self.assertEqual(len(self.d.packets(3000)), 1)

    def test_no_ipv6(self):
        self.lamp()
        self.d.receive(question("lamp.local", 28))
        [p] = self.d.packets(500)
        self.assertEqual((p.answers[0].type, p.answers[0].data[-3:]), (47, b"\0\1\x40"))
        self.assertEqual(p.additional[0].data, ME)

    def test_not_too_often(self):
        self.lamp()
        for _ in range(20):
            self.d.receive(question("_hap._tcp.local", PTR))
            self.d.do("wait", 50)
        self.assertLessEqual(len(self.d.packets(2000)), 3)

    def test_unicast(self):
        self.lamp()
        self.d.do("frame", ARP.hex())
        ask = question("_hap._tcp.local", PTR)[:-2] + b"\x80\1"
        self.d.receive(ask)
        self.assertEqual([p.to for p in self.d.packets(500)], [OTHER])
        self.d.do("wait", 40000)
        self.d.receive(ask)  # the others have not heard it for a long time
        self.assertEqual([p.to for p in self.d.packets(500)], [GROUP])

    def test_race(self):  # both want the name in the same moment: the larger address gets it
        for other, lost in (("10.0.0.2", True), ("9.0.0.2", False)):
            d = Device(self.stack)
            d.do("host", "lamp")
            d.do("address", ME)
            while not d.packets(20):
                pass
            d.receive(struct.pack(">6H", 0, 0, 1, 0, 1, 0) + encode("lamp.local") + struct.pack(">HH", ANY, 1) +
                      answer("lamp.local", A, address(other))[12:])
            self.assertEqual(len(d.packets(900)), 0 if lost else 3)
            d.end()

    def test_others_are_ignored(self):
        self.lamp()
        self.d.receive(answer("lamp.local", A, address(ME)))  # our own, from a repeater
        self.d.receive(answer("lamp.local", A, address(OTHER), ttl=0))
        self.d.receive(answer("lamp.local", A, address(OTHER)), from_port=40000)
        self.d.receive(answer("lamp2.local", A, address(OTHER)))
        self.assertEqual(self.d.packets(3000), [])
        self.assertEqual(self.d.name(), "lamp")

    def test_random(self):
        self.lamp()
        r = random.Random(1)
        probe = struct.pack(">6H", 0, 0, 1, 0, 1, 0) + encode("lamp.local") + struct.pack(">HH", ANY, 1)
        good = [question("_hap._tcp.local", PTR), question("My lamp._hap._tcp.local", ANY), probe,
                answer("lamp.local", A, address(OTHER)),
                answer("My lamp._hap._tcp.local", SRV, struct.pack(">3H", 0, 0, 1) + encode("other.local")),
                answer("_hap._tcp.local", PTR, encode("My lamp._hap._tcp.local")),
                question("_hap._tcp.local", PTR) + b"\xc0\x0c\0\x0c\0\1\0\0\0\x78\0\2\xc0\x0c"]
        for i in range(6000):
            b = bytearray(r.choice(good))
            for _ in range(r.randrange(6)):
                b[r.randrange(len(b))] = r.choice((0, 1, 0xC0, 0xFF, 63, 64, r.randrange(256)))
            if r.random() < 0.3:
                b = b[:r.randrange(len(b) + 1)]
            if r.random() < 0.3:
                b += r.randbytes(r.randrange(300))
            if r.random() < 0.1:
                b = bytearray(r.randbytes(r.randrange(600)))
            self.d.receive(bytes(b), from_port=r.choice((5353, 5353, 40000)))
            if r.random() < 0.3:
                self.d.do("wait", r.randrange(700))
            self.d.frames.clear()
        self.d.do("wait", 60000)
        self.d.do("host", "fine")
        self.d.packets(30000)
        self.assertEqual(self.d.name(), "fine")


class WithLwip(Mdns, unittest.TestCase):
    stack = "lwip"

    def test_member_of_the_group(self):
        self.d.do("host", "lamp")
        self.d.do("address", ME)
        self.d.do("wait", 5000)
        reports = [f for f in self.d.frames if f[12:14] == b"\x08\0" and f[23] == 2]
        self.assertIn(address(GROUP), [f[30:34] for f in reports])


class WithOurs(Mdns, unittest.TestCase):  # it is in no group: what goes to 224.0.0.x needs none, RFC 4541 2.1.2
    stack = "tip"


if __name__ == "__main__":
    unittest.main()
