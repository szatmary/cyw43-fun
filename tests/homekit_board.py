"""HomeKit on a board: python tests/homekit_board.py PORT [case ...], with the program homekit_board of tests/homekit.
Needs the Python packages cryptography and pyserial.

This PC is the only controller and has to be on the same network. The name of the network is line 1 of
~/.cyw43-test-wifi, the password line 2; they only go to the board over USB. --list shows the cases. Each case starts
with an accessory that nobody has paired, except those that say otherwise.
"""

import argparse
import random
import socket
import statistics
import struct
import time

import homekit_serial
from homekit_controller import Connection, Controller, Refused
from homekit_saving import saving_fails
from homekit_serial import run, timed

CODE = "482-17-593"
LAMP, LEVEL, HUE, TEMPERATURE, LOCK, LOCK_TARGET, PRESS, MIREDS = range(8)  # accessory.h
ON, BRIGHTNESS = "25", "8"  # Apple's numbers
PORT = 51826


class Board(homekit_serial.Board):
    def __init__(self, path, wifi=None, connect=socket.create_connection):
        self.secrets = self.wifi = wifi or homekit_serial.wifi()
        self.way = connect
        super().__init__(path)

    def up(self):
        """Joins after a restart. Returns whether the accessory is paired."""
        self.wait("ready 0,", seconds=20)
        self.command("n " + self.wifi[0])
        self.command("w " + self.wifi[1])
        line = self.wait("open", "not joined", "no HomeKit", seconds=60).split()
        assert line[0] == "open", " ".join(line)
        self.host = line[1]
        return line[2] == "1"

    def connect(self):
        return Connection(PORT, self.host, self.way)

    def secured(self, owner):
        c = self.connect()
        owner.verify(c)
        return c

    def paired(self):
        owner, c = Controller(), self.connect()
        owner.pair(c, CODE)
        self.wait("paired 1")
        owner.verify(c)
        return owner, c


def ids(c):
    status, all = c.json("GET", "/accessories")
    assert status == 200
    return {x["type"]: x["iid"] for s in all["accessories"][0]["services"] for x in s["characteristics"]}


def write(c, iid, **what):
    status, body = c.json("PUT", "/characteristics", {"characteristics": [{"aid": 1, "iid": iid, **what}]})
    assert status == 204, (status, body)


def read(c, iid):
    status, body = c.json("GET", f"/characteristics?id=1.{iid}")
    assert status == 200, (status, body)
    return body["characteristics"][0]["value"]


# ---- Cases ---------------------------------------------------------------------------------------


def case_pair(b):
    """Time of each step of pairing, and of ten pair-verify."""
    b.fresh()
    time.sleep(6)  # the accessory prepares
    b.state()
    owner, c = Controller(), b.connect()
    (salt, B), first = timed(owner.setup_start, c)
    K, second = timed(owner.setup_prove, c, CODE, salt, B)
    _, third = timed(owner.setup_exchange, c, K)
    b.wait("paired 1")
    print(f"pair-setup: {first:.0f} + {second:.0f} + {third:.0f} ms, with the work of this PC")
    print("during pair-setup:", b.state())
    times = []
    for _ in range(10):
        c = b.connect()
        times.append(timed(owner.verify, c)[1])
        c.close()
        time.sleep(0.2)
    print(f"pair-verify: median {statistics.median(times):.0f} ms, longest {max(times):.0f} ms")
    print("during pair-verify:", b.state())


def case_soon(b):
    """Pairing right after the start, when nothing is prepared."""
    b.fresh()
    owner, c = Controller(), b.connect()
    print(f"pair-setup right after the start: {timed(owner.pair, c, CODE)[1]:.0f} ms")


def case_wrong_code(b):
    b.fresh()
    owner, c = Controller(), b.connect()
    try:
        owner.pair(c, "482-17-594")
        raise AssertionError("paired with a wrong code")
    except Refused:
        pass
    owner.pair(c, CODE)


def case_values(b):
    """Reading, writing and events, and everything again after a restart."""
    b.fresh()
    owner, c = b.paired()
    other = b.secured(owner)
    (all), ms = timed(ids, c)
    print(f"/accessories: {ms:.0f} ms")
    times = []
    for i in range(20):
        times.append(timed(lambda: write(c, all[ON], value=bool(i % 2)))[1])
        line = b.wait("written")
        assert [float(w) for w in line.split()[1:]] == [LAMP, i % 2], line
        assert read(other, all[ON]) == i % 2
    print(f"write: median {statistics.median(times):.1f} ms, longest {max(times):.1f} ms")
    write(other, all[BRIGHTNESS], ev=True)
    b.command(f"set {LEVEL} 42")
    assert other.event() == {all[BRIGHTNESS]: 42}
    write(c, all[BRIGHTNESS], value=77)
    assert other.event() == {all[BRIGHTNESS]: 77}
    assert b.restart(), "not paired after a restart"
    c = b.secured(owner)
    assert ids(c) == all
    write(c, all[ON], value=True)


def case_many(b):
    """Eight connections at once, a ninth that has to go, and one that ends without a word."""
    b.fresh()
    owner, c = b.paired()
    all = ids(c)
    eight = [c] + [b.secured(owner) for _ in range(7)]
    for c in eight:
        write(c, all[BRIGHTNESS], ev=True)
    try:
        ninth = b.secured(owner)
        ninth.close()
        raise AssertionError("a ninth connection")
    except (OSError, EOFError):
        pass
    for level in 10, 20, 30:
        b.command(f"set {LEVEL} {level}")
        for c in eight:
            assert c.event() == {all[BRIGHTNESS]: level}
        time.sleep(1.1)
    eight[3].socket.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    eight[3].close()  # a reset
    time.sleep(0.5)
    eight[3] = b.secured(owner)
    ids(eight[3])
    print("with 8 connections:", b.state())


def case_power_cut(b):
    """The board restarts in the middle of saving, see board.c. It must be paired or not, and work."""
    b.fresh()
    seen = {True: 0, False: 0}
    for step in (1, 2, 3, 4, 7, 10, 11, 99):
        owner, c = Controller(), b.connect()
        K = owner.setup_prove(c, CODE, *owner.setup_start(c))
        b.command(f"cut {step}")
        b.wait("cut")
        since = time.time()
        c.socket.settimeout(2)  # the board does not say that it goes
        try:
            owner.setup_exchange(c, K)
        except (OSError, EOFError):
            pass
        b.gone(since)
        paired = b.up()
        print(f"cut at step {step}: {'paired' if paired else 'not paired'}")
        seen[paired] += 1
        if paired and owner.accessory:
            b.secured(owner)
        if paired:
            b.fresh()
        else:
            c = b.connect()
            owner.pair(c, CODE)
            b.fresh()
    print("paired after", seen[True], "cuts, not after", seen[False])


def case_saving(b):
    """Saving fails, or the application does not do it in time."""
    saving_fails(b, CODE)


def case_use(b, seconds=240):
    """Goes on with the use of an accessory: writes, reads, events and new connections."""
    b.fresh()
    print(use(b, b.paired()[0], seconds), b.state())


def use(b, owner, seconds):
    c = b.secured(owner)
    all = ids(c)
    watcher = b.secured(owner)
    write(watcher, all[BRIGHTNESS], ev=True)
    end, count, longest = time.time() + seconds, 0, 0
    try:
        while time.time() < end:
            level = random.randrange(101)
            before = read(c, all[BRIGHTNESS])
            ms = timed(lambda: write(c, all[BRIGHTNESS], value=level))[1]
            longest = max(longest, ms)
            assert read(watcher, all[BRIGHTNESS]) == level
            if level != before:
                assert watcher.event() == {all[BRIGHTNESS]: level}
            if not count % 10:
                c.close()
                c = b.secured(owner)
                assert ids(c) == all
            count += 1
            time.sleep(random.random())
    finally:
        c.close()
        watcher.close()
    return f"{count} writes in {seconds} s, longest {longest:.0f} ms:"


def case_long(b, minutes=75):
    """`use` for 75 minutes, with every event of the connection to the access point, such as new keys. Goes on after a
    lost connection and fails at the end."""
    b.fresh()
    owner, c = b.paired()
    c.close()
    start, lost, shown = time.time(), 0, 0

    def say(*text):
        print(f"{(time.time() - start) / 60:5.1f} min", *text, flush=True)

    while time.time() < start + minutes * 60:
        try:
            say(use(b, owner, 300), b.state())
        except (OSError, EOFError) as e:
            lost += 1
            say("LOST", type(e).__name__)
            time.sleep(5)
        for when, text in b.wifi_events[shown:]:
            print(f"      access point at {(when - start) / 60:.1f} min: {text}", flush=True)
            shown += 1
    assert not lost, f"{lost} connections lost"


CASES = {name[5:]: f for name, f in globals().items() if name.startswith("case_")}


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("port", nargs="?")
    p.add_argument("cases", nargs="*")
    p.add_argument("--list", action="store_true")
    a = p.parse_args()
    if a.list or not a.port:
        for name, f in CASES.items():
            print(f"{name:12}{f.__doc__ or ''}")
        return
    run(Board(a.port), a.cases or CASES, CASES)


if __name__ == "__main__":
    main()
