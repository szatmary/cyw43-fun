"""Our own link layer of Bluetooth LE (firmware/bt) on the PC:  python tests/blectl_native.py [case ...]
Needs a C compiler and the Python package cryptography. tests/blectl/sim.py is the air: two controllers and what a test does
to their packets. Checked against the sample data of the Bluetooth Core Specification (volume 6, part C) and AES-CCM of
the package, and by what the other side and the host see. Each check of a packet has a case that breaks it."""

import ctypes, pathlib, random, struct, sys, tempfile
from cryptography.hazmat.primitives.ciphers.aead import AESCCM

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "blectl"))
import sim

bad = 0


def ok(name, good, more=""):
    global bad
    bad += not good
    print("ok  " if good else "FAIL", name, more if not good else "")
    return good


def h(text):
    return bytes.fromhex(text.replace(" ", ""))


# ---- Pieces: encryption, channels, checks ---------------------------------------------------------------------------

def bench(library):
    """The library without a controller that runs: only AES works"""
    kinds = dict(sim.Air._fields_)
    nothing = {name: kind(lambda *a: 0) for name, kind in kinds.items()}
    nothing["aes"] = kinds["aes"](lambda key, block, to: ctypes.memmove(to, sim.aes(ctypes.string_at(key, 16), ctypes.string_at(block, 16)), 16) and None)
    air = sim.Air(**nothing)
    lib = sim.load(library, air)
    lib.keep = air
    return lib


class Ccm:
    def __init__(s, lib, central, key, diversifier, iv):
        s.lib, s.state = lib, ctypes.create_string_buffer(48)
        lib.ccm_key(s.state, central, key, diversifier, iv)

    def seal(s, header, data):
        b = ctypes.create_string_buffer(data, len(data) + 4)
        return b.raw if s.lib.ccm_seal(s.state, header, b, len(data)) else None

    def open(s, header, data):
        b = ctypes.create_string_buffer(data, len(data))
        return b.raw[:-4] if s.lib.ccm_open(s.state, header, b, len(data)) else None

    def count(s, sent, heard):
        struct.pack_into("<QQ", s.state, 24, sent, heard)


def case_ccm(library):
    lib = bench(library)
    key = h("4C68384139F574D836BCF34E9DFB01BF")[::-1]
    diversifier, iv = h("1302F1E0DFCEBDAC 7968574635241302"), h("24ABDCBA BEBAAFDE")
    c, p = Ccm(lib, True, key, diversifier, iv), Ccm(lib, False, key, diversifier, iv)
    ok("ccm: the session key of the standard", c.state.raw[:16] == h("99AD1B5226A37E3E058E3B8E27C2C666"))
    text1, text2 = h("1700636465666768696A6B6C6D6E6F707131323334353637383930"), h("17003736353433323130414243444546 4748494A4B4C4D4E4F5051")
    packets = [(c, p, 0x0F, h("06"), h("9F CDA7F448")), (p, c, 0x07, h("06"), h("A3 4C13A415")),
               (c, p, 0x0E, text1, h("7A70D66415226DF26B17839A060405596BD6564F796B5B9CE6FF32F75A6D33")),
               (p, c, 0x06, text2, h("F38881E7BD94C9C369B9A66846DD4786AA8C39CE540D0DAE3ADCDF89B96088"))]
    good = True
    for sender, receiver, header, text, sealed in packets:
        out = sender.seal(header, text)
        good &= out == sealed and receiver.open(header ^ 0x1C, out) == text  # the bits of a repetition are not in the check
    ok("ccm: the four packets of the standard, both ways", good)
    r = random.Random(1)
    good = True
    for size in [1, 15, 16, 17, 27, 31, 32, 33, 247, 251]:
        number, header, text = r.randrange(1 << 39), r.randrange(256), r.randbytes(size)
        c.count(number, 0), p.count(0, number)
        nonce = (number | 1 << 39).to_bytes(5, "little") + iv
        want = AESCCM(c.state.raw[:16], tag_length=4).encrypt(nonce, text, bytes([header & 0xE3]))
        good &= c.seal(header, text) == want and p.open(header, want) == text
    ok("ccm: as AES-CCM of the package, 1 to 251 bytes", good)
    text = r.randbytes(40)
    c.count(7, 0)
    sealed = c.seal(0x02, text)
    def opens(data, header=0x02, number=7, side=p):
        side.count(0, number)
        return side.open(header, data) is not None
    ok("ccm: the packet opens", opens(sealed))
    ok("ccm: any changed bit is found", not any(opens(sealed[: i // 8] + bytes([sealed[i // 8] ^ 1 << i % 8]) + sealed[i // 8 + 1 :]) for i in range(8 * len(sealed))))
    ok("ccm: another kind of packet is found", not opens(sealed, header=0x03) and not opens(sealed, header=0x01))
    ok("ccm: another number is found", not opens(sealed, number=6) and not opens(sealed, number=8))
    ok("ccm: the own direction is found", not opens(sealed, side=c))
    ok("ccm: cut short is found", not any(opens(sealed[:n]) for n in range(len(sealed))))
    c.count(1 << 39, 0)
    p.count(0, 1 << 39)
    ok("ccm: no packet after the last number", c.seal(2, text) is None and p.open(2, sealed) is None)


class Channels(ctypes.Structure):
    _fields_ = [("map", ctypes.c_uint8 * 5), ("used", ctypes.c_uint8 * 37), ("count", ctypes.c_uint8), ("hop", ctypes.c_uint8),
                ("unmapped", ctypes.c_uint8), ("second", ctypes.c_bool), ("id", ctypes.c_uint16)]


def case_pdu(library):
    lib = bench(library)
    def channels(second, map_, events, access=0x8E89BED6, hop=0):
        c = Channels(second=second, id=access >> 16 ^ access & 0xFFFF, hop=hop)
        lib.pdu_channels(ctypes.byref(c), map_)
        return [lib.pdu_channel(ctypes.byref(c), e) for e in events]
    every, nine = h("FFFFFFFF1F"), h("0006E000 1E")
    ok("channels: the second way, sample data with 37 channels", channels(True, every, [1, 2, 3]) == [20, 6, 21])
    ok("channels: the second way, sample data with 9 channels", channels(True, nine, [6, 7, 8]) == [23, 9, 34])
    first = channels(False, every, range(37), hop=7)
    ok("channels: the first way goes over all channels", first[:3] == [7, 14, 21] and sorted(first) == list(range(37)))
    used = [i for i in range(37) if nine[i // 8] >> i % 8 & 1]
    both = channels(False, nine, range(500), hop=11) + channels(True, nine, range(500), access=0x12345678)
    ok("channels: only channels of the map", set(both) == set(used))

    def access(a):
        return bool(lib.pdu_access_ok(ctypes.c_uint32(a)))
    ok("access address: good ones", access(0x5A3C9E71) and access(0x71764129))
    ok("access address: the one of advertising and its neighbours", not access(0x8E89BED6) and not any(access(0x8E89BED6 ^ 1 << i) for i in range(32)))
    ok("access address: four equal bytes", not access(0x5A5A5A5A))
    ok("access address: more than six equal bits in a row", not access(0x5A01FC71) and not access(0x5A3F8071) and access(0x5A07E471))
    ok("access address: more than 24 changes", not access(0x55555553))
    ok("access address: fewer than two changes in the six highest bits", not access(0xFC3C9E71) and not access(0x073C9E71))

    def connect(**change):
        f = dict(access=0x5A3C9E71, crc=0x123456, window=2, offset=3, interval=24, latency=0, timeout=100, map=every, hop=7, accuracy=1)
        f.update(change)
        d = struct.pack("<I3sBHHHH5sB", f["access"], f["crc"].to_bytes(3, "little"), f["window"], f["offset"], f["interval"], f["latency"],
                        f["timeout"], f["map"], f["hop"] | f["accuracy"] << 5)
        return bool(lib.pdu_connect(d, ctypes.create_string_buffer(64)))
    ok("request to connect: a good one", connect() and connect(interval=6, window=5, offset=6) and connect(interval=3200, timeout=3200, window=8))
    wrong = dict(interval=[5, 3201], window=[0, 9], offset=[25], latency=[500], timeout=[9, 3201, 6], hop=[4, 17, 0], map=[bytes(5), h("0100000000"), h("FFFFFFFFFF")])
    for field, values in wrong.items():
        ok(f"request to connect: wrong {field}", not any(connect(**{field: v}) for v in values))
    ok("request to connect: a window as long as the interval", not connect(interval=6, window=6))
    ok("request to connect: a time limit that two skipped events pass", not connect(interval=100, latency=3, timeout=100) and connect(interval=100, latency=3, timeout=101))

    lengths = [11, 7, 1, 22, 12, 0, 0, 1, 8, 8, 0, 0, 5, 1, 8, 23, 23, 2, 0, 0, 8, 8, 2, 2, 4, 2]
    good = all(bool(lib.pdu_control_ok(bytes([op]) + bytes(n), 1 + n)) == (n == lengths[op]) for op in range(26) for n in range(28))
    ok("control packets: only the length of each kind", good and not lib.pdu_control_ok(b"", 0) and not any(lib.pdu_control_ok(bytes([op]) + bytes(27), n) for op in range(26, 256) for n in range(1, 28)))


# ---- Two controllers ---------------------------------------------------------------------------------------------------

RESET, SET_MASK, SET_MASK_2, LE_SET_MASK, DISCONNECT, READ_REMOTE_VERSION = 0x0C03, 0x0C01, 0x0C63, 0x2001, 0x0406, 0x041D
LE_SET_RANDOM, LE_ADV_SET, _, LE_ADV_DATA, LE_ADV_ANSWER, LE_ADV_ON, LE_SCAN_SET, LE_SCAN_ON, LE_CONNECT, LE_CONNECT_CANCEL = range(0x2005, 0x200F)
LE_WHITE_CLEAR, LE_WHITE_ADD, LE_WHITE_REMOVE, LE_UPDATE, LE_SET_CHANNELS, LE_READ_CHANNELS, LE_ASK_FEATURES = range(0x2010, 0x2017)
LE_ENCRYPT, LE_KEY, LE_NO_KEY = 0x2019, 0x201A, 0x201B
LE_SET_LENGTH, LE_WRITE_LENGTH, WRITE_QUIET = 0x2022, 0x2024, 0x0C7C
DISCONNECTED, ENCRYPTED, REMOTE_VERSION, PACKETS_DONE, KEY_RENEWED, LE, QUIET = 0x05, 0x08, 0x0C, 0x13, 0x30, 0x3E, 0x57
CONNECTED, HEARD, UPDATED, FEATURES, KEY_WANTED, LENGTHS, CHANNEL_CHOICE = 1, 2, 3, 4, 5, 7, 0x14
HANDLE = struct.pack("<H", 0x40)
A, B = "02:AA:BB:CC:DD:01", "02:AA:BB:CC:DD:02"
KEY = bytes(range(0x10, 0x20))


class Pair:
    """A peripheral p and a central c on one air"""

    def __init__(s, library, start=0xFFF00000):
        s.world = sim.World(start)
        s.pending, s.change, s.lost, s.dice = [], None, 0, random.Random(5)
        s.world.tamper = s.tamper
        s.p, s.c = sim.Node(s.world, library, "p", A, 1), sim.Node(s.world, library, "c", B, 2)
        for n in (s.p, s.c):
            assert n.command(RESET) == b"\0"
            for mask in SET_MASK, SET_MASK_2, LE_SET_MASK:
                assert n.command(mask, b"\xff" * 8) == b"\0"

    def advertise(s, kind=0, interval=0x20, data=b"\x02\x01\x06", answer=b"", filter_=0, target=None, on=True):
        target = target or sim.Node.__new__(sim.Node)
        parameters = struct.pack("<HHBBB6sBB", interval, interval, kind, 0, 0, getattr(target, "address", bytes(6)), 7, filter_)
        r = [s.p.command(LE_ADV_SET, parameters), s.p.command(LE_ADV_DATA, bytes([len(data)]) + data.ljust(31, b"\0")),
             s.p.command(LE_ADV_ANSWER, bytes([len(answer)]) + answer.ljust(31, b"\0"))]
        return r + [s.p.command(LE_ADV_ON, bytes([on]))]

    def connect(s, interval=24, latency=0, timeout=100, listed=False, length=None):
        """Advertises and connects. Returns the two events, None where none came"""
        if length:
            for n in (s.p, s.c):
                n.command(LE_WRITE_LENGTH, struct.pack("<HH", length, 2120))
        s.advertise()
        peer = bytes(7) if listed else b"\0" + s.p.address
        s.c.command(LE_CONNECT, struct.pack("<HHB7sBHHHHHH", 16, 16, listed, peer, 0, interval, interval, latency, timeout, 0, 0))
        return s.c.event(LE, CONNECTED), s.p.event(LE, CONNECTED)

    def exchange(s, count=3, size=20, us=3000000):
        """Data both ways; True if all of it arrives in order, and as often as sent"""
        r = random.Random(size)
        sent = {n: [r.randbytes(size) for _ in range(count)] for n in (s.p, s.c)}
        for n in (s.p, s.c):
            n.data.clear()
            for d in sent[n]:
                n.send(d)
        def done():
            s.p.up(), s.c.up()
            return all(len(b"".join(d for _, d in n.data)) >= count * size for n in (s.p, s.c))
        s.world.until(done, us)
        s.world.sleep(100000)
        s.p.up(), s.c.up()
        def whole(n):  # the packets of the host again, from the pieces
            out = []
            for first, d in n.data:
                if first:
                    out.append(d)
                elif out:
                    out[-1] += d
            return out
        return whole(s.p) == sent[s.c] and whole(s.c) == sent[s.p]

    def encrypt(s, key=KEY, peer_key=KEY):
        """The central starts it, the host of the peripheral gives its key. Returns the events of both, central first"""
        status = s.c.command(LE_ENCRYPT, HANDLE + bytes(range(8)) + struct.pack("<H", 0x1234) + key)
        wanted = s.p.event(LE, KEY_WANTED)
        if wanted is None:
            return status, None
        assert wanted[1:] == HANDLE + bytes(range(8)) + struct.pack("<H", 0x1234), wanted.hex()
        s.p.command(LE_KEY, HANDLE + peer_key) if peer_key else s.p.command(LE_NO_KEY, HANDLE)
        return s.c.event(ENCRYPTED), s.p.event(ENCRYPTED, us=300000)

    def air(s, since=0):
        return [t for t in s.world.log[since:] if t.channel < 37]

    def inject(s, to, kind, data):
        """The next empty packet for `to` arrives as this one: kind 3 = control, 2 = start of data, 1 = more data"""
        s.pending.append((to, kind, data))

    def loss(s, share, seed=5):
        s.lost, s.dice = share, random.Random(seed)

    def tamper(s, t, receiver):
        if t.channel < 37 and s.dice.random() < s.lost:
            return None
        for i, (to, kind, data) in enumerate(s.pending):
            if to is receiver and t.channel < 37 and not t.data:
                del s.pending[i]
                return t.header & ~3 | kind, data
        return s.change(t, receiver) if s.change else (t.header, t.data)

    def ended(s, node, us=3000000):
        """The reason that the host of `node` gets for the end of the connection, None if it goes on"""
        e = node.event(DISCONNECTED, us=us)
        return e[3] if e else None

    def said(s, node, since):
        """The control packets that `node` has sent in the open, without repetitions"""
        out = []
        for t in s.air(since):
            if t.node is node and t.header & 3 == 3 and t.data not in out[-1:]:
                out.append(t.data)
        return out


def case_connect(library):
    t = Pair(library)
    ok("advertising: the commands", t.advertise(data=b"\x02\x01\x06\x05\x09Pico", answer=b"\x03\x03\x0f\x18") == [b"\0"] * 4)
    t.world.sleep(200000)
    seen = [x for x in t.world.log if x.node is t.p]
    ok("advertising: on the three channels in turn, every 20 to 30 ms", [x.channel for x in seen[:6]] == [37, 38, 39] * 2 and 20000 <= seen[3].start - seen[0].start <= 30000, str(seen[:6]))
    ok("advertising: address and data", all(x.header == 0x20 and x.data == t.p.address + b"\x02\x01\x06\x05\x09Pico" for x in seen))
    ok("scanning: the commands", t.c.command(LE_SCAN_SET, struct.pack("<BHHBB", 0, 16, 16, 0, 0)) == b"\0" and t.c.command(LE_SCAN_ON, b"\1\0") == b"\0")
    report = t.c.event(LE, HEARD)
    ok("scanning: the advertisement is reported", report == b"\2\1\0\0" + t.p.address + b"\x09\x02\x01\x06\x05\x09Pico" + bytes([0xCE]), report and report.hex())
    t.c.command(LE_SCAN_ON, b"\0\0")
    t.p.command(LE_ADV_ON, b"\0")
    c, p = t.connect()
    ok("connection: both hosts are told", bool(c and p), f"{c} {p}")
    ok("connection: roles, addresses and timing", c and p and c[1:] == b"\0\x40\0\0\0" + t.p.address + struct.pack("<HHH", 24, 0, 100) + b"\0" and
       p[1:] == b"\0\x40\0\1\0" + t.c.address + struct.pack("<HHH", 24, 0, 100) + b"\5", f"{c} {p}")
    ok("connection: the second way to choose channels", t.c.event(LE, CHANNEL_CHOICE) == b"\x14\x40\0\1" and t.p.event(LE, CHANNEL_CHOICE) == b"\x14\x40\0\1")
    t.world.sleep(1000000)
    events = t.air()
    both = [x for x in events if x.node is t.c], [x for x in events if x.node is t.p]
    ok("connection: an event every 30 ms, each answered after 150 us", len(both[0]) >= 30 and len(both[0]) == len(both[1]) and
       all(b.start - a.start == 30000 for a, b in zip(both[0], both[0][1:])) and all(b.start - a.end == 150 for a, b in zip(*both)), f"{len(both[0])} {len(both[1])}")
    ok("connection: it stays", not t.c.event(DISCONNECTED, us=1000) and not t.p.event(DISCONNECTED, us=1000))
    ok("data: three packets each way", t.exchange())
    ok("data: and each is acknowledged to its host", len([1 for n in (t.p, t.c) for c, d in n.events if c == PACKETS_DONE and d == b"\1\x40\0\1\0"]) == 6)


def case_procedures(library):
    t = Pair(library)
    c, p = t.connect(length=247)
    want = struct.pack("<HHHH", 247, 2088, 247, 2088)
    ok("lengths: both hosts hear of 247 bytes", t.c.event(LE, LENGTHS) == b"\7" + HANDLE + want and t.p.event(LE, LENGTHS) == b"\7" + HANDLE + want)
    since = len(t.world.log)
    ok("lengths: data of 240 bytes", t.exchange(size=240) and sum(len(x.data) == 240 for x in t.air(since)) == 6)
    t.c.command(LE_ASK_FEATURES, HANDLE), t.p.command(LE_ASK_FEATURES, HANDLE)
    features = b"\4\0" + HANDLE + bytes([0x3D, 0x40, 0, 0, 0, 0, 0, 0])
    ok("features: asked by the central and by the peripheral", t.c.event(LE, FEATURES) == features and t.p.event(LE, FEATURES) == features)
    t.c.command(READ_REMOTE_VERSION, HANDLE), t.p.command(READ_REMOTE_VERSION, HANDLE)
    version = b"\0" + HANDLE + b"\x09\xff\xff\1\0"
    ok("version: both ask, each says its own once", t.c.event(REMOTE_VERSION) == version and t.p.event(REMOTE_VERSION) == version and
       sum(x.data[:1] == b"\x0c" and x.header & 3 == 3 for x in t.air()) == 2)
    ok("update: only the central may", t.p.command(LE_UPDATE, HANDLE + struct.pack("<HHHHHH", 40, 40, 0, 200, 0, 0)) == 0x1A and
       t.c.command(LE_UPDATE, HANDLE + struct.pack("<HHHHHH", 40, 40, 0, 200, 0, 0)) == 0)
    updated = b"\3\0" + HANDLE + struct.pack("<HHH", 40, 0, 200)
    ok("update: both hosts hear of the new interval", t.c.event(LE, UPDATED) == updated and t.p.event(LE, UPDATED) == updated)
    since = len(t.world.log)
    t.world.sleep(500000)
    mine = [x.start for x in t.air(since) if x.node is t.c]
    ok("update: events every 50 ms, answered", 9 <= len(mine) <= 11 and all(b - a == 50000 for a, b in zip(mine, mine[1:])) and len(t.air(since)) == 2 * len(mine))
    ok("update: data goes on", t.exchange())
    few = h("0F0000F000")
    ok("channels: a map of the host", t.c.command(LE_SET_CHANNELS, few) == b"\0")
    t.world.sleep(600000)
    since = len(t.world.log)
    t.world.sleep(2000000)
    used = {x.channel for x in t.air(since)}
    ok("channels: both sides use only these from then on", used == {0, 1, 2, 3, 28, 29, 30, 31} and len(t.air(since)) >= 78, str(sorted(used)))
    ok("channels: both hosts can read the map", t.c.command(LE_READ_CHANNELS, HANDLE) == b"\0" + HANDLE + few and t.p.command(LE_READ_CHANNELS, HANDLE) == b"\0" + HANDLE + few)
    ok("the end: the central ends it", t.c.command(DISCONNECT, HANDLE + b"\x13") == 0 and t.ended(t.c) == 0x16 and t.ended(t.p) == 0x13)
    t.c.up(), t.c.events.clear()
    ok("the end: data for the connection that is gone changes nothing", t.c.send(b"late") is None and not t.c.event(PACKETS_DONE, us=100000))

    t = Pair(library, start=1000)
    t.connect(latency=4, timeout=300)
    t.world.sleep(2000000)
    since = len(t.world.log)
    t.world.sleep(3000000)
    sent = [sum(x.node is n for x in t.air(since)) for n in (t.c, t.p)]
    ok("skipped events: a peripheral with nothing to say answers every fifth event", sent[0] in (99, 100, 101) and sent[1] in (19, 20, 21), str(sent))
    since = len(t.world.log)
    ok("skipped events: data goes at once both ways", t.exchange(us=400000))
    # the central does not acknowledge the last packet, so the peripheral waits for its time limit of 3 s
    ok("the end: the peripheral ends it", t.p.command(DISCONNECT, HANDLE + b"\x15") == 0 and t.ended(t.c) == 0x15 and t.ended(t.p, 4000000) == 0x16)

    t = Pair(library)
    t.connect()
    t.loss(0.3)
    ok("lost packets: with three of ten lost, all data arrives once and in order", t.exchange(count=8, size=60, us=20000000))
    t.loss(1)
    ok("lost packets: with all lost, both end after the time limit of 1 s", t.ended(t.c) == 0x08 and t.ended(t.p) == 0x08)

    t = Pair(library)
    t.loss(1)
    c, p = t.connect()
    start = t.world.now
    ok("never a packet: both hosts hear that it did not begin, after six events", bool(c and p) and t.ended(t.c, 400000) == 0x3E and t.ended(t.p, 400000) == 0x3E and t.world.now - start < 400000)

    t = Pair(library)
    t.change = lambda x, r: None if x.node is t.p and x.channel < 37 and x.data else (x.header, x.data)
    t.connect()
    t.p.send(b"never arrives")
    t.world.sleep(500000)
    first = [x for x in t.air() if x.node is t.p and x.data]
    ok("no acknowledgement: the same packet goes again until it is heard", len(first) >= 15 and len({(x.header & 8, x.data) for x in first}) == 1)
    t.change = None
    t.world.sleep(200000)
    t.c.up()
    ok("no acknowledgement: then it arrives once", [d for _, d in t.c.data] == [b"never arrives"] and t.exchange())


def case_lists(library):
    t = Pair(library)
    ok("list: add, twice, remove, clear", t.p.command(LE_WHITE_ADD, b"\0" + t.c.address) == b"\0" and t.p.command(LE_WHITE_ADD, b"\0" + t.c.address) == b"\0" and
       t.p.command(LE_WHITE_REMOVE, b"\0" + t.c.address) == b"\0" and t.p.command(LE_WHITE_CLEAR) == b"\0")
    ok("list: full after 8", [t.p.command(LE_WHITE_ADD, bytes([0, i, 0, 0, 0, 0, 0])) for i in range(9)] == [b"\0"] * 8 + [b"\7"])
    t.advertise(filter_=2)
    t.c.command(LE_CONNECT, struct.pack("<HHB7sBHHHHHH", 16, 16, 0, b"\0" + t.p.address, 0, 24, 24, 0, 100, 0, 0))
    ok("list: a central that is not on it is not answered", t.p.event(LE, CONNECTED, us=300000) is None and t.ended(t.c, 400000) == 0x3E)
    t.p.command(LE_ADV_ON, b"\0")
    t.p.command(LE_WHITE_CLEAR), t.p.command(LE_WHITE_ADD, b"\0" + t.c.address)
    t.c.command(LE_WHITE_ADD, b"\0" + t.p.address)
    t.advertise(filter_=2)
    t.c.command(LE_CONNECT, struct.pack("<HHB7sBHHHHHH", 16, 16, 1, bytes(7), 0, 24, 24, 0, 100, 0, 0))
    ok("list: one that is on it connects, and finds its peripheral by its own list", bool(t.p.event(LE, CONNECTED) and t.c.event(LE, CONNECTED)) and t.exchange())

    t = Pair(library)
    ok("starting: a second start is refused, a cancelled one ends with the event of no connection",
       t.c.command(LE_CONNECT, struct.pack("<HHB7sBHHHHHH", 16, 16, 0, b"\0" + t.p.address, 0, 24, 24, 0, 100, 0, 0)) == 0 and
       t.c.command(LE_CONNECT, struct.pack("<HHB7sBHHHHHH", 16, 16, 0, b"\0" + t.p.address, 0, 24, 24, 0, 100, 0, 0)) == 0x0C and
       t.c.command(LE_CONNECT_CANCEL) == b"\0" and t.c.event(LE, CONNECTED)[:2] == b"\1\2" and t.c.command(LE_CONNECT_CANCEL) == b"\x0c")
    t.advertise(kind=3)
    t.c.command(LE_CONNECT, struct.pack("<HHB7sBHHHHHH", 16, 16, 0, b"\0" + t.p.address, 0, 24, 24, 0, 100, 0, 0))
    ok("advertising that takes no connection gets none", t.c.event(LE, CONNECTED, us=300000) is None and any(x.header & 15 == 2 for x in t.world.log))
    ok("commands: too short, unknown, wrong values", t.p.command(LE_ADV_SET, bytes(14)) == b"\x12" and t.p.command(0x2060) == b"\1" and
       t.p.command(LE_ADV_ON, b"\0") == b"\0" and t.p.command(LE_ADV_SET, struct.pack("<HHBBB6sBB", 16, 16, 0, 0, 0, bytes(6), 7, 0)) == b"\x12" and
       t.p.command(LE_ADV_SET, struct.pack("<HHBBB6sBB", 32, 32, 1, 0, 0, bytes(6), 7, 0)) == b"\x11" and t.p.command(LE_ADV_DATA, bytes([32]) + bytes(31)) == b"\x12" and
       t.p.command(LE_SET_CHANNELS, bytes(5)) == b"\x12" and t.p.command(DISCONNECT, HANDLE + b"\x13") == 2)


CASES = {"ccm": case_ccm, "pdu": case_pdu, "connect": case_connect, "procedures": case_procedures, "lists": case_lists}

if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        library = sim.build(folder)
        for name in sys.argv[1:] or CASES:
            CASES[name](library)
    print("failed:", bad)
    sys.exit(bad != 0)
