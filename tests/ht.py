"""802.11n frames between two boards that run tools/monitor, without firmware: python tests/ht.py SENDER RECEIVER
Needs tests/ht.c: python tools/chip_build.py --out build --radio --include firmware/radio --header tests/ht_frames.h tests/ht.c
The network whose channel is used is in the file ~/.cyw43-test-wifi, its first line is the name. See docs/80211n.md"""

import collections, math, os, pathlib, struct, sys, time, zlib

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "python"))
from cyw import *

DBM = int(os.environ.get("DBM", 17))
MBPS = (6.5, 13, 19.5, 26, 39, 52, 58.5, 65)
CODING = (0x00, 0x08, 0x0A, 0x10, 0x12, 0x19, 0x1A, 0x1C)  # as in MAC_TX_OFDM, from brcmsmac
LEGACY = {6: (0xB, 0x00), 24: (0x9, 0x10), 36: (0xD, 0x12), 48: (0x8, 0x19), 54: (0xC, 0x1A)}
ME, YOU = b"\x02HT\0\0\1", b"\x02HT\0\0\2"
START, CHECKSUM, LISTEN = 1, 0x4000, 0x10


def fcs(d):
    return struct.pack("<I", zlib.crc32(d))


def mpdu(number, bytes_, to=YOU):  # a data frame outside of any network, its checksum not included
    return struct.pack("<HH6s6s6sH", 8, 0, to, ME, ME, number << 4) + bytes(
        (number + i) & 255 for i in range(bytes_ - 24)
    )


def symbols(mcs, psdu):
    return math.ceil((22 + 8 * psdu) / (MBPS[mcs] * 4))


def l_sig(mcs, short, psdu):  # 3 bytes for each 4 us that follow the old header
    return 3 * (math.ceil(symbols(mcs, psdu) * (0.9 if short else 1)) + 4) - 3


def air_us(mcs, short, psdu):
    return 36 + symbols(mcs, psdu) * (3.6 if short else 4)


def ht_sig(mcs, short, psdu, parts):
    return struct.pack("<BHBH", mcs, psdu, 7 | parts << 3 | short << 7, 0)


def delimiter(length):
    v, c = length << 4, 0xFF
    for i in range(16):
        c = (c << 1 ^ (7 if (c >> 7 ^ v >> i) & 1 else 0)) & 255
    return struct.pack("<HBB", v, int(f"{~c & 255:08b}"[::-1], 2), 0x4E)


def aggregate(frames):  # complete, with all checksums
    d = b""
    for f in frames:
        d += bytes(-len(d) % 4) + delimiter(len(f) + 4) + f + fcs(f)
    return d


def allowed(n):
    if n < 0:
        sys.exit("stopped: the chip has heard no beacon of our access point for this channel and does not send")


def send(p, w, rate, ofdm, lsig, count=50, checksum=True, gap=300, answered=0):
    p.write("frame", w + bytes(-len(w) % 4))
    control = START | LISTEN | (CHECKSUM if checksum else 0)
    n = p.send(struct.pack("<8H", rate, ofdm, lsig, len(w) - 6, control, count, gap, answered), timeout=20)
    allowed(n)
    _, a, b = struct.unpack("<3I", p.read("aired", 0, 12))
    return n, a / 96, b / 96


def heard(p):
    k = "us kind part status bytes plcp good dbm head".split()
    return [dict(zip(k, struct.unpack("<I4H6s?b96s", x[:116]))) for x in p.pop("heard")]


def ours(p):  # frames from the other board, each number once
    return list({x["head"][22:24]: x for x in heard(p) if x["head"][10:16] == ME}.values())


def element(d, kind):  # of a beacon
    d = d[36:]
    while len(d) >= 2 + (d[1] if len(d) > 1 else 0):
        if d[0] == kind:
            return d[2 : 2 + d[1]]
        d = d[2 + d[1] :]


def find(p):  # our access point where it is strongest: the channel that its beacon names, and its address
    name, best = open(os.path.expanduser("~/.cyw43-test-wifi"), "rb").readline().strip(), None
    for channel in range(1, 12):
        p.tune(channel)
        heard(p)
        time.sleep(0.35)
        for h in heard(p):
            if h["head"][0] == 0x80 and element(h["head"], 0) == name and element(h["head"], 3) == bytes([channel]):
                best = max(best or (-99, 0), (h["dbm"], channel, h["head"][16:22]))
    if not best:
        sys.exit("our network is not there")
    return best[1], struct.pack("<B32s6s", len(name), name, best[2])


def kinds(p, t):
    p.write("kinds", bytes(64))
    time.sleep(t)
    k = struct.unpack("<16I", p.read("kinds"))
    print("everybody's frames in %g s, all/good:" % t, {n: k[2 * i : 2 * i + 2] for i, n in enumerate(("1-11", "6-54", "HT", "3", "4", "5", "6", "7")) if k[2 * i]})


def chip(port):
    c = Chip(port)
    c.up(96)
    p = c.load(str(HERE.parent / "build/ht.bin") if not os.environ.get("HT") else os.environ["HT"])
    return p


def singles(a, b):
    print("single frames, 50 each: sent, us on air (expected), received good, their header")
    def row(name, w, rate, ofdm, lsig, us):
        if b:
            heard(b)
        n, lo, hi = send(a, w, rate, ofdm, lsig)
        got = heard(b) if b else []
        h = list({x["head"][22:24]: x for x in got if x["head"][10:16] == ME}.values())
        x = h[0] if h else None
        print("  %-16s %3d  %6.1f to %6.1f (%5.1f)  %3d" % (name, n, lo, hi, us, len(h)),
              "kind %04x part %04x end %04x bytes %d plcp %s %d dBm" % (x["kind"], x["part"], x["status"], x["bytes"], x["plcp"].hex(), x["dbm"]) if x else "", flush=True)
        bad = collections.Counter((x["kind"], x["status"], x["plcp"][:4].hex()) for x in got if not x["good"]).most_common(2)
        if len(h) < 25 and b:
            print("      not good: " + ", ".join("%d of kind %04x end %04x plcp %s" % (n, *k) for k, n in bad))
    for m, (code, c) in LEGACY.items():
        f = mpdu(m, 300)
        v = code | (len(f) + 4) << 5
        v |= (bin(v).count("1") & 1) << 17
        row("%d Mb/s" % m, struct.pack("<IH", v, 0) + f, 0x41, 2 | c << 8, 0, 20 + 4 * math.ceil((22 + 8 * 304) / (4 * m)))
    for size in (300, 1500):
        for m in range(8):
            for short in (0, 1):
                f = mpdu(m, size)
                row("MCS %d%s %d" % (m, " short" if short else "", size), ht_sig(m, short, size + 4, 0) + f, 0x42, 2 | CODING[m] << 8, l_sig(m, short, size + 4), air_us(m, short, size + 4))


def legacy(mbps, f):
    v = LEGACY[mbps][0] | (len(f) + 4) << 5
    return struct.pack("<IH", v | (bin(v).count("1") & 1) << 17, 0) + f


def power(a, b):  # the detector of the transmitter sees nothing below 7 dBm
    for size in (480, 1500):  # the short ones come without DMA
        print("%d bytes, good of 50, by the transmit power" % size)
        f = mpdu(1, size)
        what = [("%d Mb/s" % r, legacy(r, f), 0x41, 2 | LEGACY[r][1] << 8, 0) for r in (24, 36, 48, 54)]
        what += [("MCS %d" % m, ht_sig(m, 0, size + 4, 0) + f, 0x42, 2 | CODING[m] << 8, l_sig(m, 0, size + 4)) for m in (4, 5, 6, 7)]
        for dbm in (DBM, 14, 11, 8):
            a.power(dbm)
            send(a, *what[0][1:], count=30)  # until the chip has found the power
            line = ""
            for name, *w in what:
                heard(b)
                send(a, *w)
                line += "  %s %2d" % (name, len(ours(b)))
            print("  %2d dBm:%s" % (dbm, line), flush=True)
    a.power(DBM)


def block_ack(number, good):
    return legacy(24, struct.pack("<HH6s6sHHQ", 0x94, 0, ME, YOU, 5, number << 4, good))


def results(a, b):  # of the answers: how many b gave, how many a heard, and when
    given, least, most = struct.unpack("<3I", b.read("answers"))
    began, soonest, latest = struct.unpack("<3I", a.read("gaps"))
    good = [x for x in heard(a) if x["head"][:1] == b"\x94" and x["head"][10:16] == YOU]
    us = lambda v, n: "%.1f" % (v / 96) if n else "-"
    print("   answers given %d, %s to %s us after the end; heard %d good of %d, pause %s to %s us" % (
        given, us(least, given), us(most, given), len(good), began, us(soonest, began), us(latest, began)), flush=True)


def answers(a, b):
    f = ht_sig(3, 0, 304, 0) + mpdu(1, 300)
    for late in (0, 2, 4, 5, 6, 8, 12):
        b.answer_with(block_ack(1, 1).ljust(36, b"\0"), late)
        heard(a)
        n, _, _ = send(a, f, 0x42, 2 | CODING[3] << 8, l_sig(3, 0, 304), answered=1, gap=1000)
        print("frame, MCS 3, answered with a Block Ack at 24 Mb/s, %d us later than possible: sent %d" % (late, n))
        results(a, b)


def parts(a, b, m, sizes):
    d = aggregate([mpdu(i, n) for i, n in enumerate(sizes)])
    b.write("watch", struct.pack("<I", len(d)))
    b.write("part_count", bytes(4))
    b.write("step_count", bytes(4))
    n, lo, hi = send(a, ht_sig(m, 0, len(d), 1) + d, 0x42, 2 | CODING[m] << 8, l_sig(m, 0, len(d)), 5, False, 3000, answered=1)
    time.sleep(0.05)
    print("aggregate made by us, MCS %d of %s, %d bytes: sent %d, %.1f us (%.1f)" % (m, sizes, len(d), n, hi, air_us(m, 0, len(d))))
    results(a, b)
    seen(b)


def seen(b):
    k = struct.unpack("<I", b.read("part_count"))[0]
    size = len(b.read("parts")) // 8
    for i in range(min(k, 8)):
        x = b.read("parts", size * i, size)
        print("   part %d: length %d bytes %d status %04x checksum %s" % (i, *struct.unpack("<3H", x[:6]), "good" if x[6] else "WRONG"), x[8:].hex())
    lines(b, "status %04x bytes %4d kind %04x part %04x", lambda x: (x[0], x[2], x[3]))


def lines(p, form, key=lambda x: x):  # the trace; key: what counts as a change
    n = struct.unpack("<I", p.read("step_count"))[0]
    r = [(r[0], (r[1] >> 16, r[1] & 0xFFFF, r[2] >> 16, r[2] & 0xFFFF)) for r in struct.iter_unpack("<3I", p.read("steps", 0, 12 * n))]
    last = None
    for i, (t, x) in enumerate(r):
        if key(x) != last or i == n - 1:
            print("   %7.1f us  " % ((t - r[0][0]) / 96) + form % x)
        last = key(x)


def by_mac(a, b, m, sizes, head=6, after=None):  # the MAC makes the aggregate. head: of the PLCP header that the later parts have
    at, w, n, total = [], b"", [], 0
    for i, k in enumerate(sizes):
        total += -total % 4 + 4 + k + 4
    sig = ht_sig(m, 0, total, 1)
    for i, k in enumerate(sizes):
        w += bytes(-len(w) % 4)
        at.append(len(w))
        w += (sig if not i else sig[:head]) + mpdu(i, k)
        n.append(len(w) - at[i])
    if not after:  # when half of the part before is out
        after, t = [0], 36
        for k in sizes[:-1]:
            after.append(int(t + (k + 8) * 4 / MBPS[m]))
            t += (k + 8) * 8 / MBPS[m]
    for name, v in (("watch", total), ("part_count", 0), ("step_count", 0)):
        b.write(name, struct.pack("<I", v))
    a.write("frame", w + bytes(-len(w) % 4))
    eight = lambda l: struct.pack("<8H", *(l + [0] * (8 - len(l))))
    sent = a.send_parts(struct.pack("<5H", 0x42, 2 | CODING[m] << 8, l_sig(m, 0, total), 5, len(sizes)) + eight(at) + eight(n) + eight(after), timeout=5)
    allowed(sent)
    _, lo, hi = struct.unpack("<3I", a.read("aired", 0, 12))
    print("aggregate made by the MAC, MCS %d of %s, %d bytes, header %d, after %s us: sent %d, %.1f us (%.1f)" % (m, sizes, total, head, after, sent, hi / 96, air_us(m, 0, total)))
    lines(a, "status %04x move %04x aggregate %04x bytes %4d", lambda x: x[:3])
    time.sleep(0.05)
    results(a, b)
    seen(b)


if __name__ == "__main__":
    a = chip(sys.argv[1])
    b = chip(sys.argv[2]) if len(sys.argv) > 2 else None
    a.start(1, DBM)
    channel, network = find(a)
    print("channel", channel)
    a.write("network", network)
    a.tune(channel)
    if b:
        b.start(channel, DBM)
    kinds(a, 2)
    singles(a, b)
    if b:
        a.write("watch", struct.pack("<I", 0xFFFF))  # its trace is that of the transmitter
        b.write("network", network)
        kinds(b, 1)
        answers(a, b)
        b.answer_with(block_ack(0, 0xF).ljust(36, b"\0"), 0)
        for m, sizes in ((0, (100, 100)), (3, (100, 200, 300)), (7, (100, 200, 300, 400))):
            parts(a, b, m, sizes)
        for head in (6, 0):
            by_mac(a, b, 0, (200, 200), head)
            by_mac(a, b, 3, (200, 300, 400), head)
            by_mac(a, b, 7, (400, 400, 400, 400), head)
        b.answer_with(bytes(36), 1000)
        power(a, b)
