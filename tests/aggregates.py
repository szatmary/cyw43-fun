"""802.11n as firmware/radio/wmac.c receives it, from one board to wmac.c on another:
python tests/aggregates.py SENDER RECEIVER [rates.bin]     both with tools/monitor, the programs are those of tests/rates.py

- encrypted frames with a traffic class (QoS) one by one, at the old rates and at MCS 0 to 7
- aggregates (A-MPDU) of them, whole, with holes and with damaged parts. Each is answered with a Block Ack, which must list exactly
  the frames that wmac.c has given on
- the question for that list (Block Ack request), which also moves its beginning
- aggregates that break off, and what comes after them

It uses the channel of our own access point, see tests/ht.py. Nothing damaged may be given on and no list may be wrong, and of what
was sent not more than MOST_LOST percent may be missing."""

import pathlib, struct, sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE / "virtual")]
import ht, rates
from cipher import ccmp_seal
from cyw import Chip

KEY = bytes(range(16))
COUNT, ROUNDS = 30, 12
MOST_LOST = {5: 40, 6: 60, 7: 75}  # 64-QAM, see docs/80211n.md
MOST_LOST_ELSE = 20
failures = []


def check(ok, text):
    print("%s %s" % ("ok  " if ok else "FAIL", text), flush=True)
    if not ok:
        failures.append(text)


def frame(number, size, cls=0, key=KEY):  # from the access point to the station, sealed
    head = struct.pack("<HH6s6s6sHH", 0x0288, 0, ht.YOU, ht.ME, ht.ME, number << 4, cls)
    return ccmp_seal(key, head, number + 1, bytes((number + 1 + i) & 255 for i in range(size)))


def given(b):  # what wmac.c gave on since the last call: (number, class, bytes of content), and whether all of it was right
    got = [struct.unpack("<I", x[:4])[0] for x in b.pop("classed")]
    return [(v & 0xfff, v >> 16 & 15, v >> 20) for v in got], all(v & 0x3000 == 0x3000 for v in got)


def send_ht(a, m, psdu, parts, count, short=0):  # short: the guard interval
    return ht.send(a, ht.ht_sig(m, short, len(psdu) + (0 if parts else 4), parts) + psdu, 0x42, 2 | ht.CODING[m] << 8,
                   ht.l_sig(m, short, len(psdu) + (0 if parts else 4)), count, not parts, 2000, 1)[0]


def lists(a):  # the Block Acks that the sender heard: class, number of the first frame, bits
    out = []
    for x in ht.heard(a):
        h = x["head"]
        if h[0] == 0x94 and h[4:10] == ht.ME and h[10:16] == ht.YOU:
            control, start, bits = struct.unpack("<HHQ", h[16:28])
            out.append((control >> 12, start >> 4, bits) if control & 0xfff == 5 else None)
    return out


def pause(a):  # us from the end of the last frame of the sender to the answer, as the sender sees it; None = there was none
    began, soonest, _ = struct.unpack("<3I", a.read("gaps"))
    return soonest / 96 if began else None


def span(pauses):
    v = [x for x in pauses if x is not None]
    return "%.1f to %.1f us" % (min(v), max(v)) if v else "none"


def singles(a, b):
    print("One by one, taken of so many on air:")
    for size in (60, 400, 1500):
        for name, rate, short in [("%g Mb/s" % r, r, 0) for r in (1, 11, 6, 24, 54)] + [
                ("MCS %d%s" % (m, " short" if s else ""), -m, s) for m in range(8) for s in ((0, 1) if m in (0, 4) else (0,))]:
            f = frame(7, size, 3)
            given(b)
            if rate > 0:
                n = rates.sent(a, rate, f, False)
            else:
                n = send_ht(a, -rate, f, 0, rates.COUNT, short)
            got, right = given(b)
            lost = MOST_LOST.get(-rate, MOST_LOST_ELSE) if rate <= 0 else rates.MOST_LOST.get(rate, MOST_LOST_ELSE)
            # the sender gives each a number of its own
            ok = right and all(g[1:] == (3, size) for g in got) and n >= rates.COUNT / 2 and (n - len(got)) * 100 <= n * lost
            check(ok, "%4d bytes %11s: %2d/%d" % (size, name, len(got), n))


def rounds(a, b, m, sizes, cls, damaged=(), skipped=(), first=100, short=0):
    """Aggregates of frames first, first + 1, ... with these sizes of content. damaged: these of them have a wrong proof;
    skipped: are not sent. short: the guard interval"""
    answered = whole = 0
    wrong, pauses = [], []
    for r in range(ROUNDS):
        start = (first + 300 * r) % 4096
        b.block(cls, start)
        given(b), ht.heard(a)
        numbers = [(start + i) % 4096 for i in range(len(sizes)) if i not in skipped]
        parts = [frame(n, sizes[(n - start) % 4096], cls, bytes(16) if (n - start) % 4096 in damaged else KEY) for n in numbers]
        send_ht(a, m, ht.aggregate(parts), 1, 1, short)
        got, right = given(b)
        pauses.append(pause(a))
        good = [n for n in numbers if (n - start) % 4096 not in damaged]
        if not right or any(g[1] != cls or g[0] not in good or g[2] != sizes[(g[0] - start) % 4096] for g in got):
            wrong.append("given on: %s" % got)
        if [g[0] for g in got] != sorted((g[0] for g in got), key=lambda n: (n - start) % 4096):
            wrong.append("order: %s" % got)
        for l in lists(a):
            bits = sum(1 << (g[0] - start) % 4096 for g in got)
            if l != (cls, start, bits):
                wrong.append("list %s, but given on %s from %d" % (l, [g[0] for g in got], start))
            answered += 1
        whole += [g[0] for g in got] == good
    lost = MOST_LOST.get(m, MOST_LOST_ELSE)
    text = "MCS %d%s %s%s%s: %d of %d answered, %d whole" % (m, " short" if short else "", sizes, " damaged %s" % (damaged,) if damaged else "",
                                                             " without %s" % (skipped,) if skipped else "", answered, ROUNDS, whole)
    check(not wrong, text + ", after " + span(pauses) + (" " + "; ".join(wrong[:3]) if wrong else ""))
    check((ROUNDS - min(answered, whole)) * 100 <= ROUNDS * lost, "  not more than %d%% lost" % lost)


def asked(a, b):
    """The access point gives up frames: a Block Ack request moves the beginning of the list"""
    wrong, answers, pauses = [], 0, []
    for r in range(ROUNDS):
        start, cls = 2000 + 50 * r, 2
        b.block(cls, start)
        send_ht(a, 3, ht.aggregate([frame(start + i, 200, cls) for i in (0, 1, 3)]), 1, 1)
        got, _ = given(b)
        ht.heard(a)
        if [g[0] - start for g in got] != [0, 1, 3]:
            continue  # lost on air
        for begin, want in ((start + 1, 0b101), (start - 5, 0b101), (start + 3, 0b1), (start + 9, 0)):
            bar = struct.pack("<HH6s6sHH", 0x84, 0, ht.YOU, ht.ME, 4 | cls << 12, begin << 4)
            ht.send(a, rates.plcp(24, len(bar) + 4) + bar, 0x41, rates.WAYS[24], 0, 1, True, 2000, 1)
            begin = max(begin, start + 1)  # a number before the beginning does not move it back
            pauses.append(pause(a))
            for l in lists(a):
                answers += 1
                if l != (cls, begin, want):
                    wrong.append("asked from %d, list %s" % (begin - start, l))
    check(not wrong and answers >= 2 * ROUNDS, "Block Ack requests: %d answered %s" % (answers, "; ".join(wrong[:3])))
    return pauses


def alone(a, b):  # for comparison: the pause before an ordinary acknowledgement
    f = frame(7, 200)
    out = []
    for _ in range(ROUNDS):
        ht.send(a, rates.plcp(24, len(f) + 4) + f, 0x41, rates.WAYS[24], 0, 1, True, 2000, 1)
        out.append(pause(a))
    given(b)
    return out


def broken(a, b):
    """The sender stops in the middle of the second part. What follows must come as before"""
    for cut in (20, 60, 300):
        parts = [frame(500 + i, 400) for i in range(3)]
        d = ht.aggregate(parts)
        at = 4 + len(parts[0]) + 4 + 4 + cut
        for _ in range(5):
            ht.send(a, ht.ht_sig(3, 0, len(d), 1) + d[:at], 0x42, 2 | ht.CODING[3] << 8, ht.l_sig(3, 0, len(d)), 1, False, 2000, 1)
        got, right = given(b)
        check(right and all(g[0] == 500 for g in got), "broken off %d bytes into the second part: given on %s" % (cut, [g[0] for g in got]))
        rounds(a, b, 3, (400, 400, 400), 0)


def main(port_a, port_b):
    a = ht.chip(port_a)
    a.start(1, ht.DBM)
    channel, network = ht.find(a)
    a.write("network", network)
    a.tune(channel)
    ht.kinds(a, 2)  # it does not send before it has heard a beacon
    c = Chip(port_b)
    c.up(96)
    b = c.load(str(HERE.parent / "build/rates.bin") if len(sys.argv) < 4 else sys.argv[3])
    for e in b.start(ht.YOU, ht.DBM), b.tune(channel):
        if e:
            sys.exit("the radio does not start: %d" % e)
    b.join(ht.ME, 7)
    b.key(0, KEY, 1)
    b.begin()
    print("channel %d" % channel)
    singles(a, b)
    print("Aggregates, each sent once:")
    for m in range(8):
        rounds(a, b, m, (100, 300, 1500, 90, 90, 600), 0)
    rounds(a, b, 4, (60,) * 8, 5)
    rounds(a, b, 0, (100, 300, 1500, 90, 90, 600), 0, short=1)
    rounds(a, b, 4, (100, 300, 1500, 90, 90, 600), 0, short=1)
    rounds(a, b, 7, (1500, 1500, 1500), 0)
    rounds(a, b, 2, (1500, 1500, 1400), 0)
    rounds(a, b, 4, (700,), 1)
    rounds(a, b, 3, (200, 200, 200, 200), 0, damaged=(1,))
    rounds(a, b, 3, (200, 200, 200, 200), 0, damaged=(0, 3))
    rounds(a, b, 3, (200, 200, 200, 200, 200), 6, skipped=(1, 2))
    rounds(a, b, 3, (200, 200), 0, first=4095)
    print("     the answer to a request comes after %s, to a frame alone after %s" % (span(asked(a, b)), span(alone(a, b))))
    broken(a, b)
    count = struct.unpack("<34I", b.read("count")[:136])
    print("good %d bad %d broken %d, aggregates answered %d with %d frames given on" % (*count[:2], count[4], *count[32:34]))
    check(not count[5] and not count[6], "the DMA brought every frame: missing %d, strange %d" % count[5:7])
    print("%d failed" % len(failures))
    return bool(failures)


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
