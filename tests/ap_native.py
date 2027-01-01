"""Tests the DHCP and DNS server and the WPA2 key of the access point (addons/ap), and how the board sees whether a
network has WPA3, on this PC, without a board: python tests/ap_native.py.

Needs a C compiler with AddressSanitizer. The DHCP client here is written from RFC 2131 and 2132, the DNS client from
RFC 1035, independent of the servers."""

from ipaddress import IPv4Address
from pathlib import Path
import hashlib
import random
import struct
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
DISCOVER, OFFER, REQUEST, DECLINE, ACK, NAK, RELEASE, INFORM = range(1, 9)
MASK, ROUTER, DNS, ADDRESS, TIME, TYPE, SERVER = 1, 3, 6, 50, 51, 53, 54
LEASES, LEASE_S, PROBE_MS = 16, 600, 300
BROADCAST = IPv4Address("255.255.255.255")
NOWHERE = IPv4Address(0)
ME = IPv4Address("192.168.4.1")


def setUpModule():
    global folder, program
    folder = tempfile.TemporaryDirectory()
    program = Path(folder.name) / "ap_native"
    engine = ROOT / "addons/ap"
    subprocess.run(["cc", "-std=gnu11", "-g", "-O1", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
                    "-fno-sanitize-recover=all", f"-I{engine}", f"-I{ROOT / 'firmware/wifi'}", f"-I{ROOT / 'pico/sockets'}", ROOT / "tests/ap_native.c", engine / "dhcp_server.c",
                    engine / "dns_server.c", ROOT / "firmware/wifi/wpa_key.c",
                    ROOT / "pico/sockets/offer.c", "-o", program], check=True)


def tearDownModule():
    folder.cleanup()


class Reply:
    """Takes a DHCP reply apart and checks what every one must have"""

    def __init__(r, ip, mac, data):
        r.to, r.mac = IPv4Address(int(ip, 16)), bytes.fromhex(mac)
        d = bytes.fromhex(data)
        assert len(d) >= 300
        op, htype, hlen, hops, r.xid, secs, r.flags = struct.unpack("!BBBBIHH", d[:12])
        r.ciaddr, r.yiaddr, siaddr, giaddr = map(IPv4Address, struct.unpack("!4I", d[12:28]))
        assert (op, htype, hlen, hops, secs) == (2, 1, 6, 0, 0) and giaddr == siaddr == NOWHERE
        assert d[28:44] == r.mac + bytes(10) and not any(d[44:236]) and d[236:240] == b"\x63\x82\x53\x63"
        r.options, i = {}, 240
        while d[i] != 255:
            assert d[i] not in r.options
            r.options[d[i]] = d[i + 2:i + 2 + d[i + 1]]
            i += 2 + d[i + 1]
        assert not any(d[i + 1:])
        r.type = r.options[TYPE][0]

    def address(r, option):
        return IPv4Address(r.options[option]) if option in r.options else None


class Server:
    """The program, with a clock"""

    def __init__(s, ip="192.168.4.1", mask="255.255.255.0", gateway=1):
        s.p = subprocess.Popen([program], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        s.now, s.probes = 1000, []
        s.started = s.ask(f"start {int(IPv4Address(ip)):x} {int(IPv4Address(mask)):x} {gateway}") == ["1"]

    def ask(s, line):
        s.p.stdin.write(line + "\n")
        s.p.stdin.flush()
        out = []
        while (got := s.p.stdout.readline()) != ".\n":
            assert got, "the program has ended"
            out.append(got.strip())
        return out

    def dhcp(s, line):
        replies = []
        for words in map(str.split, s.ask(line)):
            if words[0] == "probe":
                s.probes.append(IPv4Address(int(words[1], 16)))
            else:
                replies.append(Reply(*words[1:]))
        return replies

    def wait(s, ms):
        s.now = (s.now + ms) % 2**32
        return s.dhcp(f"round {s.now}")

    def close(s):
        s.p.stdin.close()
        code = s.p.wait(10)
        s.p.stdout.close()
        assert code == 0


class Client:
    def __init__(c, server, number):
        c.server, c.mac, c.xid, c.ip = server, bytes([2, 0, 0, 0, 0, number]), number * 1000, NOWHERE

    def message(c, kind, ciaddr=NOWHERE, flags=0, options=(), giaddr=NOWHERE, mac=None):
        d = struct.pack("!BBBBIHHIIII", 1, 1, 6, 0, c.xid, 7, flags, int(ciaddr), 0, 0, int(giaddr))
        d += (mac or c.mac).ljust(16, b"\0") + bytes(192) + b"\x63\x82\x53\x63" + bytes([TYPE, 1, kind])
        for option, value in options:
            value = value.packed if isinstance(value, IPv4Address) else value
            d += bytes([option, len(value)]) + value
        return d + b"\xff"

    def send(c, *a, **k):
        c.xid += 1
        replies = c.server.dhcp(f"in {c.server.now} {c.mac.hex()} {c.message(*a, **k).hex()}")
        assert len(replies) <= 1
        assert all(r.mac == c.mac and r.xid == c.xid for r in replies)
        return replies[0] if replies else None

    def discover(c, **k):
        """Gives the offer, which may come after the question to ARP"""
        r = c.send(DISCOVER, **k)
        if not r:
            replies = [r for r in c.server.wait(PROBE_MS) if r.mac == c.mac]
            r = replies[0] if replies else None
        return r

    def request(c, offer):
        return c.send(REQUEST, options=[(ADDRESS, offer.yiaddr), (SERVER, offer.address(SERVER))])

    def join(c, **k):
        offer = c.discover(**k)
        assert offer.type == OFFER
        r = c.request(offer)
        assert r.type == ACK and r.yiaddr == offer.yiaddr
        c.ip = r.yiaddr
        return r


class Test(unittest.TestCase):
    def setUp(self):
        self.s = self.server()

    def server(self, *a, **k):
        s = Server(*a, **k)
        self.addCleanup(s.close)
        return s

    def clients(self, n):
        return [Client(self.s, i + 1) for i in range(n)]

    def find(self, c):
        return IPv4Address(int(self.s.ask(f"find {c.mac.hex()}")[0], 16))


class Dhcp(Test):
    def test_join(self):
        c = Client(self.s, 1)
        self.assertIsNone(c.send(DISCOVER))
        self.assertEqual(self.s.probes, [ME + 1])
        self.assertEqual(self.s.wait(PROBE_MS - 1), [])
        (offer,) = self.s.wait(1)
        self.assertEqual((offer.type, offer.xid, offer.yiaddr, offer.to), (OFFER, c.xid, ME + 1, ME + 1))
        self.assertEqual(self.find(c), NOWHERE)
        ack = c.request(offer)
        self.assertEqual((ack.type, ack.yiaddr, ack.to, ack.ciaddr), (ACK, ME + 1, ME + 1, NOWHERE))
        for r in offer, ack:
            self.assertEqual(r.address(MASK), IPv4Address("255.255.255.0"))
            self.assertEqual([r.address(o) for o in (SERVER, ROUTER, DNS)], [ME] * 3)
            self.assertEqual(int.from_bytes(r.options[TIME], "big"), LEASE_S)
        self.assertEqual(self.find(c), ME + 1)

    def test_without_gateway(self):
        self.s = self.server(gateway=0)
        r = Client(self.s, 1).join()
        self.assertEqual(set(r.options), {TYPE, SERVER, MASK, TIME})

    def test_broadcast(self):
        c = Client(self.s, 1)
        offer = c.discover(flags=0x8000)
        self.assertEqual((offer.to, offer.flags), (BROADCAST, 0x8000))
        r = c.send(REQUEST, flags=0x8000, options=[(ADDRESS, offer.yiaddr), (SERVER, ME)])
        self.assertEqual((r.type, r.to, r.flags), (ACK, BROADCAST, 0x8000))

    def test_all_addresses(self):
        cs = self.clients(LEASES + 1)
        for c in cs[:-1]:
            c.join()
        self.assertEqual([c.ip for c in cs[:-1]], [ME + 1 + i for i in range(LEASES)])
        self.assertIsNone(cs[-1].discover())
        cs[5].send(RELEASE, ciaddr=cs[5].ip, options=[(SERVER, ME)])
        cs[-1].join()
        self.assertEqual(cs[-1].ip, cs[5].ip)
        self.assertIsNone(cs[5].discover())

    def test_same_address_again(self):
        a, b = self.clients(2)
        a.join(), b.join()
        probes = len(self.s.probes)
        offer = a.send(DISCOVER)  # came back: no need to ask around
        self.assertEqual((offer.type, offer.yiaddr, len(self.s.probes)), (OFFER, a.ip, probes))
        a.send(RELEASE, ciaddr=a.ip, options=[(SERVER, ME)])
        self.assertEqual(self.find(a), NOWHERE)
        new = Client(self.s, 9)
        new.join()
        self.assertEqual(new.ip, ME + 3)  # an unused one before the old one of a
        old = a.ip
        a.join()
        self.assertEqual(a.ip, old)

    def test_wanted_address(self):
        a, b, c = self.clients(3)
        a.join(options=[(ADDRESS, ME + 7)])
        self.assertEqual(a.ip, ME + 7)
        b.join(options=[(ADDRESS, ME + 7)])
        self.assertEqual(b.ip, ME + 1)
        for wrong in ME, ME + 200, IPv4Address("10.0.0.5"), BROADCAST:
            with self.subTest(wrong):
                self.assertEqual(c.discover(options=[(ADDRESS, wrong)]).yiaddr, ME + 2)

    def test_renew(self):
        c = Client(self.s, 1)
        c.join()
        for i in range(5):
            self.s.wait(LEASE_S * 500)
            r = c.send(REQUEST, ciaddr=c.ip)
            self.assertEqual((r.type, r.yiaddr, r.ciaddr, r.to), (ACK, c.ip, c.ip, c.ip))
        self.s.wait(LEASE_S * 1000 - 1)
        self.assertEqual(self.find(c), c.ip)
        self.s.wait(1)
        self.assertEqual(self.find(c), NOWHERE)
        self.assertEqual(c.send(REQUEST, ciaddr=c.ip).type, ACK)  # late, but nobody has it
        self.s.wait(LEASE_S * 1000)
        for other in self.clients(LEASES + 1)[1:]:
            other.join()
        self.assertEqual(c.send(REQUEST, ciaddr=c.ip).type, NAK)

    def test_clock_overflow(self):
        self.s.now = 2**32 - 100
        c = Client(self.s, 1)
        c.join()
        self.s.wait(LEASE_S * 1000 - 1)
        self.assertEqual(self.find(c), c.ip)
        self.s.wait(1)
        self.assertEqual(self.find(c), NOWHERE)

    def test_refused(self):
        a, b = self.clients(2)
        a.join()
        for ciaddr, options in [(NOWHERE, [(ADDRESS, ME + 1)]), (ME + 1, []), (NOWHERE, [(ADDRESS, IPv4Address("10.0.0.2"))]),
                                (NOWHERE, []), (NOWHERE, [(ADDRESS, ME + 1), (SERVER, ME)])]:
            with self.subTest((ciaddr, options)):
                r = b.send(REQUEST, ciaddr=ciaddr, options=options)
                self.assertEqual((r.type, r.yiaddr, r.ciaddr, r.to), (NAK, NOWHERE, NOWHERE, BROADCAST))
                self.assertEqual(set(r.options), {TYPE, SERVER})
        self.assertEqual(self.find(a), ME + 1)
        r = a.send(REQUEST, options=[(ADDRESS, a.ip)])  # a restarted and remembers its address
        self.assertEqual((r.type, r.yiaddr), (ACK, a.ip))

    def test_other_server(self):
        a, b = self.clients(2)
        offer = a.discover()
        self.assertIsNone(a.send(REQUEST, options=[(ADDRESS, IPv4Address("10.0.0.2")), (SERVER, IPv4Address("10.0.0.1"))]))
        self.assertEqual(b.discover(options=[(ADDRESS, offer.yiaddr)]).yiaddr, offer.yiaddr)

    def test_offer_expires(self):
        a, b = self.clients(2)
        offer = a.discover()
        self.s.wait(30000)
        self.assertEqual(b.discover(options=[(ADDRESS, offer.yiaddr)]).yiaddr, offer.yiaddr)
        self.assertEqual(a.request(offer).type, NAK)

    def test_address_in_use(self):
        a, b = self.clients(2)
        self.s.ask(f"used {int(ME + 1):x} 020000000099")
        self.assertIsNone(a.send(DISCOVER))
        self.assertEqual(self.s.wait(50), [])
        (offer,) = self.s.wait(PROBE_MS)
        self.assertEqual((offer.yiaddr, self.s.probes), (ME + 2, [ME + 1, ME + 2]))
        b.join()
        self.assertEqual(b.ip, ME + 3)
        self.s.ask(f"used 0 020000000099")
        self.s.wait(60000)
        c = Client(self.s, 3)
        c.join()
        self.assertEqual(c.ip, ME + 1)

    def test_own_answer_to_arp(self):
        a = Client(self.s, 1)
        self.s.ask(f"used {int(ME + 1):x} {a.mac.hex()}")  # kept its address from before the server restarted
        a.join()
        self.assertEqual(a.ip, ME + 1)

    def test_decline(self):
        a, b = self.clients(2)
        a.join()
        first = a.ip
        self.assertIsNone(b.send(DECLINE, options=[(ADDRESS, first), (SERVER, ME)]))  # not his
        self.assertEqual(self.find(a), first)
        self.assertIsNone(a.send(DECLINE, options=[(ADDRESS, first), (SERVER, ME)]))
        a.join()
        b.join(options=[(ADDRESS, first)])
        self.assertEqual((a.ip, b.ip), (first + 1, first + 2))

    def test_release_of_others(self):
        a, b = self.clients(2)
        a.join(), b.join()
        b.send(RELEASE, ciaddr=a.ip, options=[(SERVER, ME)])
        a.send(RELEASE, ciaddr=a.ip, options=[(SERVER, ME + 9)])
        self.assertEqual((self.find(a), self.find(b)), (a.ip, b.ip))

    def test_inform(self):
        c = Client(self.s, 1)
        r = c.send(INFORM, ciaddr=ME + 100)
        self.assertEqual((r.type, r.yiaddr, r.ciaddr, r.to), (ACK, NOWHERE, ME + 100, ME + 100))
        self.assertEqual(set(r.options), {TYPE, SERVER, MASK, ROUTER, DNS})
        for wrong in NOWHERE, ME, ME - 1, ME + 254, IPv4Address("10.0.0.1"):
            self.assertIsNone(c.send(INFORM, ciaddr=wrong))

    def test_ignored(self):
        c = Client(self.s, 1)
        good = c.message(DISCOVER)

        def quiet(data):
            self.assertEqual(self.s.dhcp(f"in {self.s.now} {c.mac.hex()} {data.hex()}"), [])
            self.assertEqual(self.s.probes, [])

        for at, value in [(0, 2), (1, 6), (2, 16), (28, 4), (236, 0), (239, 0)]:
            quiet(good[:at] + bytes([value]) + good[at + 1:])
        quiet(c.message(DISCOVER, giaddr=ME))
        quiet(c.message(DISCOVER, mac=b"\2\0\0\0\0\7"))  # asks for somebody else
        for kind in 0, OFFER, ACK, NAK, 9, 255:
            quiet(c.message(kind))
        for n in range(len(good) - 2):
            quiet(good[:n])
        quiet(good[:-1] + bytes([ADDRESS, 4, 1, 2, 3]))
        quiet(good[:-1] + bytes([ADDRESS]))
        quiet(good[:-1] + bytes([200, 255]) + bytes(254))
        self.assertIsNone(c.send(DISCOVER, options=[(ADDRESS, b"\1"), (SERVER, b""), (61, bytes(255))]))
        self.assertEqual(self.s.probes, [ME + 1])  # a wrong length of what it wants does not matter

    def test_networks(self):
        for ip, mask, works in [
            ("10.0.0.1", "255.0.0.0", 1), ("192.168.4.1", "255.255.255.224", 1), ("192.168.4.1", "255.255.255.240", 0),
            ("192.168.4.0", "255.255.255.0", 0), ("192.168.4.255", "255.255.255.0", 0), ("192.168.4.1", "255.0.255.0", 0),
            ("0.0.0.1", "255.255.255.0", 0), ("127.0.0.1", "255.0.0.0", 0), ("224.0.0.1", "255.255.255.0", 0),
            ("192.168.4.1", "0.0.0.0", 0), ("192.168.4.1", "255.255.255.255", 0),
        ]:
            with self.subTest((ip, mask)):
                self.assertEqual(self.server(ip, mask).started, bool(works))

    def test_server_in_the_middle(self):
        self.s = self.server("10.1.2.5", "255.255.255.224")
        cs = self.clients(LEASES)
        for c in cs:
            c.join()
        host = [int(c.ip) & 31 for c in cs]
        self.assertEqual(host, [1, 2, 3, 4, *range(6, 18)])


class Dns(Test):
    def ask(self, data, ip=ME):
        return bytes.fromhex(self.s.ask(f"dns {int(ip):x} {data.hex()}")[0])

    @staticmethod
    def question(name, kind=1, cls=1, flags=0x0100, count=1, extra=b"", others=0):
        text = b"".join(bytes([len(x)]) + x for x in name.encode().split(b".") if x)
        return struct.pack("!6H", 0x1234, flags, count, 0, 0, others) + text + b"\0" + struct.pack("!HH", kind, cls) + extra

    def test_every_name(self):
        for name in "example.com", "a", "", ".".join(["x" * 61] * 4), "captive.apple.com":
            q = self.question(name)
            r = self.ask(q)
            self.assertEqual(struct.unpack("!6H", r[:12]), (0x1234, 0x8580, 1, 1, 0, 0))
            self.assertEqual(r[12:len(q)], q[12:])
            self.assertEqual(r[len(q):], b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 10, 4) + ME.packed)

    def test_other_types(self):
        for kind in 28, 65, 16, 12:
            q = self.question("example.com", kind)
            r = self.ask(q)
            self.assertEqual(struct.unpack("!6H", r[:12]), (0x1234, 0x8580, 1, 0, 0, 0))
            self.assertEqual(r[12:], q[12:])

    def test_edns(self):
        r = self.ask(self.question("example.com", extra=b"\0" + struct.pack("!HHIH", 41, 1232, 0, 0), others=1))
        self.assertEqual(struct.unpack("!6H", r[:12]), (0x1234, 0x8580, 1, 1, 0, 0))

    def test_errors(self):
        q = self.question("example.com")
        self.assertEqual(self.ask(self.question("example.com", flags=0x8180)), b"")  # an answer
        for n in range(12):
            self.assertEqual(self.ask(q[:n]), b"")
        for bad in [*(q[:n] for n in range(12, len(q))), self.question("a", count=0), self.question("a", count=2),
                    self.question("a", count=257), q[:12] + b"\xc0\x0c" + q[-4:], q[:12] + b"\x3fxx" * 4 + b"\0\0\1\0\1",
                    self.question(".".join(["x" * 63] * 4))]:
            r = self.ask(bad)
            self.assertEqual(r, b"\x12\x34" + struct.pack("!5H", 0x8581, 0, 0, 0, 0))
        self.assertEqual(self.ask(self.question("a", flags=0x2800))[2:], struct.pack("!5H", 0xAC84, 0, 0, 0, 0))


class Key(unittest.TestCase):
    def test_key(self):
        s = Server()
        self.addCleanup(s.close)
        for name, password, key in [  # IEEE 802.11, annex J
                (b"IEEE", b"password", "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e"),
                (b"ThisIsASSID", b"ThisIsAPassword", "0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af"),
                (b"Z" * 32, b"a" * 32, "becb93866bb8c3832cb777c2f559807c8c59afcb6eae734885001300a981cc62")]:
            self.assertEqual(s.ask(f"key {name.hex()} {password.hex()}"), [key])
        pairs = [(b"x", b"8 digits"), (b"n" * 32, b"p" * 63)]
        pairs += [(random.randbytes(random.randint(1, 32)), random.randbytes(random.randint(8, 63))) for _ in range(20)]
        for name, password in pairs:
            key = hashlib.pbkdf2_hmac("sha1", password, name, 4096, 32).hex()
            self.assertEqual(s.ask(f"key {name.hex()} {password.hex()}"), [key], (name, password))


class Offer(Test):
    """Elements of a beacon, IEEE 802.11, 9.4.2"""
    WPA3, OTHER = 1, 2

    def check(self, want, *elements):
        data = b"".join(bytes([kind, len(content)]) + content for kind, content in elements)
        self.assertEqual(self.s.ask("offer " + data.hex()), [str(want)])
        return data

    def rsn(self, *ways, pairs=1, end=bytes(2)):
        suite = b"\x00\x0f\xac"
        return 48, struct.pack("<H", 1) + suite + b"\x04" + struct.pack("<H", pairs) + pairs * (suite + b"\x04") + \
            struct.pack("<H", len(ways)) + b"".join(suite + bytes([w]) for w in ways) + end

    def test_offers(self):
        name, rates = (0, b"a name"), (1, b"\x82\x84\x8b\x96")
        self.check(self.OTHER)
        self.check(self.OTHER, name, rates)
        self.check(self.OTHER, name, self.rsn(2), rates)
        self.check(self.OTHER, name, self.rsn(1, 2, 6))
        self.check(self.WPA3, name, rates, self.rsn(8), rates)
        self.check(self.WPA3, name, self.rsn(8, pairs=2, end=b""))
        for ways in (2, 8), (8, 2), (2, 6, 8):
            self.check(self.WPA3 | self.OTHER, name, self.rsn(*ways))
        self.check(self.OTHER, name, (48, struct.pack("<H", 1)))  # the rest may be missing and is WPA2 then

    def test_broken(self):
        data = self.check(self.WPA3, self.rsn(8, end=b""))
        for n in range(len(data)):
            self.assertEqual(self.s.ask("offer " + data[:n].hex()), [str(self.OTHER)])
            if n > 2:  # the element itself is shorter
                self.check(self.OTHER, (48, data[2:n]))


class Random(unittest.TestCase):
    def test_fuzz(self):
        for seed in range(4):
            r = subprocess.run([program, "fuzz", str(seed), "100000"], capture_output=True, text=True, timeout=120)
            self.assertEqual(r.returncode, 0, r.stderr[-2000:])
            self.assertGreater(int(r.stdout.split()[0]), 10000)


if __name__ == "__main__":
    unittest.main()
