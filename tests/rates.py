"""Frames at each rate of 802.11b/g, as they are and encrypted, from one board to firmware/radio/wmac.c on another one:
python tests/rates.py SENDER RECEIVER     both with tools/monitor. Needs the Python package cryptography, and these programs:

    python tools/chip_build.py --out build --radio --include firmware/radio --header tests/ht_frames.h tests/ht.c
    python tools/chip_build.py --out build --radio --include firmware/radio --header firmware/radio/mac.h tests/rates.c firmware/radio/wmac.c firmware/radio/doze.c firmware/radio/queue.c firmware/radio/rate.c

It uses the channel of our own access point, see tests/ht.py. Two things must hold: nothing with a wrong proof is given on, its
checksum may be right or wrong, and of the good frames not more than MOST_LOST percent are thrown away. Each length up to 400 bytes
is also sent without encryption. An encrypted frame that wmac.c leaves to firmware/wifi/ccmp.c counts as good if it is whole."""

import pathlib, struct, sys, zlib

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE / "virtual")]
import ht
from cipher import ccmp_seal
from cyw import Chip

COUNT, KEY, OTHER_KEY = 50, bytes(range(16)), bytes(range(1, 17))
SIZES, MOST_PLAIN = (30, 60, 200, 400, 1000, 1500), 400  # a longer one is not taken while there is a key
MOST_LOST = {48: 40, 54: 75}  # 64-QAM, see docs/80211n.md
MOST_LOST_ELSE = 20
CODES = {6: 0xB, 9: 0xF, 12: 0xA, 18: 0xE, 24: 0x9, 36: 0xD, 48: 0x8, 54: 0xC}  # in the PLCP header
WAYS = {6: 0x002, 9: 0x202, 12: 0x802, 18: 0xA02, 24: 0x1002, 36: 0x1202, 48: 0x1902, 54: 0x1A02}  # MAC_TX_OFDM
RATES = (1, 2, 5.5, 11, *CODES)


def plcp(rate, bytes_):  # with the checksum
    if rate in CODES:
        v = CODES[rate] | bytes_ << 5
        return struct.pack("<IH", v | (bin(v).count("1") & 1) << 17, 0)
    us = -(-8 * bytes_ // rate)
    return struct.pack("<BBHH", int(10 * rate), 4 | (0x80 if rate == 11 and us * 11 / 8 - bytes_ >= 1 else 0), int(us), 0)


def sent(a, rate, frame, damaged):  # how often it was on air
    w = plcp(rate, len(frame) + 4) + frame
    if damaged:  # with a checksum of its own, which is wrong
        w += struct.pack("<I", ~zlib.crc32(frame) & 0xffffffff)
    return ht.send(a, w, 0x41 if rate in CODES else 0x40, WAYS.get(rate, 0), 0, COUNT, not damaged, 2000, 1)[0]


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
    for e in b.start(ht.YOU), b.tune(channel):
        if e:
            sys.exit("the radio does not start: %d" % e)
    b.join(ht.ME, bytes([0x16, 0xff]), -20)  # 6, 12 and 24 Mb/s for the answers, and it knows every rate
    b.key(0, KEY, 1)
    b.begin()
    forged, poor = 0, []
    print("channel %d. Taken of so many on air: as it is, encrypted, wrong key, wrong key and checksum" % channel)
    for size in SIZES:
        content = bytes(i * 7 & 255 for i in range(size))
        b.write("content", content)
        b.write("content_bytes", struct.pack("<I", size))
        head = struct.pack("<HH6s6s6sH", 0x0208, 0, ht.YOU, ht.ME, ht.ME, 0)
        good, bad = ccmp_seal(KEY, head, 1, content), ccmp_seal(OTHER_KEY, head, 1, content)
        for rate in RATES:
            line = []
            for frame, damaged in ((head + content, False), (good, False), (bad, False), (bad, True)):
                if frame[1] == head[1] and size > MOST_PLAIN:
                    line.append("    -")
                    continue
                b.write("taken", bytes(12))
                n = sent(a, rate, frame, damaged)
                given, right, closed = struct.unpack("<3I", b.read("taken"))
                forged += given - right + (closed if damaged else 0)
                whole = right + (closed if frame is not bad else 0)
                line.append("%2d/%d" % (whole if frame is not bad else given, n))
                if frame is not bad and (n < COUNT / 2 or (n - whole) * 100 > n * MOST_LOST.get(rate, MOST_LOST_ELSE)):
                    poor.append("%d bytes at %s Mb/s" % (size, rate))
                    line[-1] += " FEW"
            print("  %4d bytes %4s Mb/s:  %s" % (size, rate, "  ".join(line)), flush=True)
    print("%s %d forged or damaged frames were given on" % ("FAIL" if forged else "ok  ", forged))
    print("%s too many good frames thrown away: %s" % ("FAIL" if poor else "ok  ", ", ".join(poor) or "nowhere"))
    return bool(forged or poor)


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
