"""Starts of the Wi-Fi firmware:  python tests/firmware.py PORT [starts]     with a program of tests/firmware on the board
Each start scans for networks and runs a program next to Wi-Fi. With CYW_FIRMWARE_COMPRESSED every second one compares the RAM of the
chip with the plain firmware before it starts, and damaged firmware must give an error."""

import random, statistics, sys, time
import serial

DAMAGED = -23

port = serial.Serial(sys.argv[1], 115200, timeout=20)
starts = int(sys.argv[2]) if len(sys.argv) > 2 else 50
bad = 0


def ask(line):
    port.write(line.encode() + b"\n")
    while True:
        text = port.readline().decode(errors="replace")
        if not text:
            sys.exit("no answer to " + line)
        if text.startswith(line[0].upper() + " "):
            break
        print("    ", text.strip())  # the driver
    return {k: int(v) for k, v in (x.split("=") for x in text.split()[1:])}


def ok(name, good, *info):
    global bad
    bad += not good
    print("ok  " if good else "FAIL", name, *info, flush=True)


hello = ask("h")
print("    ", hello)
runs = []
for i in range(starts):
    r = ask("c" if hello["packed"] and i % 2 else "s")
    runs.append(r)
    good = not (r["init"] or r["on"] or r["wrong"] or r["scan"] or r["run"] or r["again"]) and r["found"]
    if not good or r["bad_run"] != DAMAGED:
        ok(f"start {i}", False, r)
ok(f"{starts} starts", not bad)
for k in "start_us", "unpack_us", "found", "run_us", "free_first", "free":
    v = [r[k] for r in runs if r[k]]
    if v:
        print(f"     {k}: {min(v)} to {max(v)}, median {statistics.median(v):.0f}")
if hello["packed"]:
    random.seed(1)
    places = [hello["unpacker"] + 32 + random.randrange(116000) for _ in range(5)]
    for at in [hello["unpacker"] + 28, *places]:  # the CRC, then packed bytes
        r = ask(f"d{at}")
        ok(f"damaged at {at}", r["init"] == 0 and r["on"] < 0 and r["run"] == DAMAGED, r)
    r = ask("s")
    ok("and a good one", r["on"] == 0 and r["run"] == 0)
sys.exit(bad != 0)
