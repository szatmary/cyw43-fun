"""Starts of the Wi-Fi firmware:  python tests/firmware.py PORT [starts]     with a program of tests/firmware on the board
Each start scans for networks and runs a program next to Wi-Fi. With CYW_FIRMWARE_COMPRESSED every second one compares the RAM of the
chip with the plain firmware before it starts, and damaged firmware must give an error. Then two large programs: one that the
chip has just room to unpack, and one that the Pico unpacks."""

import random, statistics, sys, time
import serial

NOT_RUNNING, DAMAGED, NO_MEMORY = -13, -23, -24
CHIP, PICO = 0, 1  # the two large programs, by who unpacks them

port = serial.Serial(sys.argv[1], 115200, exclusive=True, timeout=20)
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


# ---- Large programs


def program(which, heap=0, damage=-1, read=0, watchdog=0):
    return ask(f"p{which} {heap} {damage} {read} {watchdog}")


def runs(r):
    return not (r["run"] or r["call"] or r["wrong"] or r["stop"] or r["lost"] or r["heap"])


def refused(r, error):
    """Nothing started, and all memory is back"""
    return r["run"] == error and r["call"] == NOT_RUNNING and not (r["stop"] or r["lost"] or r["heap"])


r = ask("i")
ok("Wi-Fi on", not r["init"] and not r["on"], r)
first = [program(which) for which in (CHIP, PICO)]
if hello["packed"]:
    ok("who unpacks", [r["who"] for r in first] == [1, 2], *first)
for which, name in (CHIP, "just below the limit"), (PICO, "just above"):
    all_runs = [program(which) for _ in range(20)]
    failed = [r for r in all_runs if not runs(r)]
    us = [r["us"] for r in all_runs]
    ok(f"20 starts of the program {name}", not failed, *failed[:3], f"{min(us)} to {max(us)} us")
if hello["packed"]:
    ok("from read()", runs(program(PICO, read=1)))
    us = first[PICO]["us"]
    ok("with a watchdog that nobody feeds", runs(program(PICO, watchdog=us * 5 // 4000)), f"of {us * 5 // 4000} ms")
    for heap in 1000, 12900:
        r = program(PICO, heap=heap)
        ok(f"{heap} bytes of heap are too few", refused(r, NO_MEMORY), r)
    ok("13100 are enough", runs(program(PICO, heap=13100)))
    ok("the chip needs none", runs(program(CHIP, heap=1000)))
    for which in PICO, CHIP:
        packed, moves = first[which]["packed"], first[which]["moves"]
        places = [0, 1, 4, *sorted(random.randrange(5, packed - 16) for _ in range(6)), packed - 16]
        if which == PICO:
            places += [packed, packed + moves - 1]  # the list of moved words lies apart
        for at in places:
            r = program(which, damage=at)
            ok(f"damaged at {at} of {packed}", refused(r, DAMAGED), r)
        # After the last byte with data comes an end mark that nobody needs: an error there, or the right program
        ends = [program(which, damage=at) for at in range(packed - 15, packed)]
        found = sum(refused(r, DAMAGED) for r in ends)
        ok("damaged in the last 15 bytes", found + sum(map(runs, ends)) == 15, f"{found} found, the others changed nothing")
        ok("and a good one", runs(program(which)))
r = ask("n")
ok("Wi-Fi still works", not r["scan"] and r["found"], r)
ask("e")
sys.exit(bad != 0)
