"""HomeKit over Bluetooth LE between two boards: python tests/homekit_ble_board.py ACCESSORY RADIO [case ...], the two
serial ports. ACCESSORY has the program homekit_ble_board of tests/homekit, RADIO the one of tests/homekit/radio; the
controller runs on this PC. The radio only works with the address of ACCESSORY. Needs cryptography and pyserial.

Each case starts with an accessory that nobody has paired. --list shows the cases.
"""

import argparse
import random
import statistics
import struct
import time

import homekit_serial
from homekit_ble_controller import Link, broadcast, parse_air, regular, resume, session_of
from homekit_controller import Controller, Refused, add_pairing, list_pairings
from homekit_radio import Denied, Radio
from homekit_saving import saving_fails
from homekit_serial import run, timed
from tcp_stream import Stream

CODE = "482-17-593"
LAMP, LEVEL, HUE, TEMPERATURE = range(4)  # accessory.h
ON, BRIGHTNESS, NAME = (0x43, 0x25), (0x43, 0x08), (0x3E, 0x23)


class Accessory(homekit_serial.Board):
    def __init__(self, path, radio):
        super().__init__(path)
        self.radio, self.lost = Radio(radio), 0
        self.up()
        self.radio.start(self.address)

    def up(self):
        end = time.time() + 20
        while time.time() < end:
            s = self.state()
            if "address" in s and s["paired"] != "-1":
                self.address = s["address"]
                return s["paired"] == "1"
            time.sleep(0.2)
        raise AssertionError(f"no accessory: {self.wait('ready')}, {s}")

    def connect(self, part=200):
        try:
            self.radio.ask("x")
            self.radio.other("disconnected")
        except Denied:  # there was no connection
            pass
        self.radio.others = []  # of earlier connections
        self.radio.ask("c")
        if not getattr(self.radio, "numbers", None):  # they stay the same
            _, ms = timed(self.radio.discover)
            print(f"finding everything: {ms:.0f} ms")
        c = Link(self.radio, self.radio.numbers, part)
        c.iid = lambda name: self.radio.numbers[name][1]
        return c

    def begin(self, work):
        """Returns a new connection and the result of work(connection), its first use. Bluetooth itself may fail to begin
        one (reason 3e: the first packets got lost), then it tries again like a phone; `lost` counts that."""
        while True:
            c = self.connect()
            try:
                return c, work(c)
            except Denied as e:
                reason = str(e).split()[-1] if "disconnected" in str(e) else self.radio.other("disconnected")[0]
                if reason != "3e":
                    raise Denied(f"disconnected {reason}") from e
                self.lost += 1

    def secured(self, owner):
        return self.begin(owner.verify)[0]

    def paired(self):
        owner, c = Controller(), self.connect()
        owner.pair(c, CODE)
        self.wait("paired 1")
        owner.verify(c)
        return owner, c


# ---- Cases ---------------------------------------------------------------------------------------


def case_pair(b):
    """Time of each step of pairing, of pair-verify and of pair-resume."""
    b.fresh()
    pair(b)


def pair(b):
    b.connect()
    time.sleep(6)  # the accessory prepares
    owner, c = Controller(), b.connect()
    b.state()
    (salt, B), first = timed(owner.setup_start, c)
    K, second = timed(owner.setup_prove, c, CODE, salt, B)
    _, third = timed(owner.setup_exchange, c, K)
    b.wait("paired 1")
    print(f"pair-setup: {first:.0f} + {second:.0f} + {third:.0f} ms, with the radio and the work of this PC")
    print("during pair-setup:", b.state())
    times = []
    for _ in range(5):
        c, (_, ms) = b.begin(lambda c: timed(owner.verify, c))
        times.append(ms)
    print(f"pair-verify: median {statistics.median(times):.0f} ms, longest {max(times):.0f} ms")
    times, session = [], session_of(c.shared)
    for _ in range(5):
        shared = c.shared
        c, (session, ms) = b.begin(lambda c: timed(resume, c, shared, session))
        times.append(ms)
        assert c.read(c.iid(NAME)) == b"Test lamp"
    print(f"pair-resume: median {statistics.median(times):.0f} ms, longest {max(times):.0f} ms")
    print("during both:", b.state())
    return owner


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
    times = []
    for i in range(20):
        times.append(timed(c.write, c.iid(ON), bytes([i % 2]))[1])
        line = b.wait("written")
        assert [float(w) for w in line.split()[1:]] == [LAMP, i % 2], line
        assert c.read(c.iid(ON)) == bytes([i % 2])
    print(f"write: median {statistics.median(times):.0f} ms, longest {max(times):.0f} ms")
    b.radio.subscribe(c.iid(BRIGHTNESS))
    for level in 42, 43, 44:
        b.command(f"set {LEVEL} {level}")
        b.radio.event(c.iid(BRIGHTNESS))
        assert c.read(c.iid(BRIGHTNESS)) == struct.pack("<i", level)
    for i in range(15):
        other = Controller(f"{i:036}".encode())
        add_pairing(c, other)
    assert len(list_pairings(c)) == 16  # 1184 bytes
    assert b.restart(), "not paired after a restart"
    c = b.secured(owner)
    assert len(list_pairings(c)) == 16
    c.write(c.iid(ON), b"\1")


def case_air(b):
    """What the accessory sends without a connection, also an encrypted value."""
    b.fresh()
    data, signal = b.radio.air()
    print(f"signal {signal} dBm")
    assert regular(data)["unpaired"] == 1
    owner, c = b.paired()
    level = c.iid(BRIGHTNESS)
    t = c.configure_protocol((1, b""), (2, b""))
    key, state = t[4], struct.unpack("<H", t[1])[0]
    c.configure(level, (1, b"\1\0"), (2, 1))
    b.connect()
    b.radio.ask("x")
    b.radio.other("disconnected")
    data, _ = b.radio.air()
    assert regular(data)["unpaired"] == 0 and regular(data)["state"] == state, regular(data)
    b.command(f"set {LEVEL} 42")
    data, _ = b.radio.air(lambda a: parse_air(a)[0xFF][2] == 0x11, 2.5)
    assert broadcast(data, key, state + 1)[1:] == (level, struct.pack("<i", 42) + bytes(4))
    data, _ = b.radio.air(lambda a: parse_air(a)[0xFF][2] == 6)
    assert regular(data)["state"] == state + 1
    assert b.restart()
    data, _ = b.radio.air()
    assert regular(data)["state"] > state, "the state number has gone back"


def case_silent(b):
    """A phone that does nothing has to go."""
    b.fresh()
    b.connect()
    _, ms = timed(b.radio.other, "disconnected", 15)
    print(f"disconnected after {ms / 1000:.1f} s")
    assert ms > 5000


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
        try:
            owner.setup_exchange(c, K)
        except Denied:
            pass
        b.gone(since)
        paired = b.up()
        print(f"cut at step {step}: {'paired' if paired else 'not paired'}")
        seen[paired] += 1
        if paired and owner.accessory:
            b.secured(owner)
        if not paired:
            owner.pair(b.connect(), CODE)
        b.fresh()
    print("paired after", seen[True], "cuts, not after", seen[False])


def case_saving(b):
    """Saving fails, or the application does not do it in time."""
    saving_fails(b, CODE)


def case_use(b, seconds=200):
    """Goes on with the use of an accessory: writes, reads, events and new connections."""
    b.fresh()
    use(b, b.paired()[0], seconds)


def use(b, owner, seconds):
    b.lost = 0
    c = b.secured(owner)
    b.radio.subscribe(c.iid(BRIGHTNESS))
    end, count, writes, events, connections = time.time() + seconds, 0, [], [], []
    while time.time() < end:
        level = random.randrange(101)
        if random.random() < 0.5:
            writes.append(timed(c.write, c.iid(BRIGHTNESS), struct.pack("<i", level))[1])
        elif c.read(c.iid(BRIGHTNESS)) != struct.pack("<i", level):
            b.command(f"set {LEVEL} {level}")
            events.append(timed(b.radio.event, c.iid(BRIGHTNESS))[1])
        assert c.read(c.iid(BRIGHTNESS)) == struct.pack("<i", level)
        if not count % 20:
            c, ms = timed(b.secured, owner)
            connections.append(ms)
            b.radio.subscribe(c.iid(BRIGHTNESS))
        count += 1
        time.sleep(random.random() / 2)
    print(f"{count} changes in {seconds} s, {b.lost} of {len(connections) + b.lost + 1} connections failed to begin:", b.state())
    for name, times in ("write", writes), ("event", events), ("connection with pair-verify", connections):
        print(f"{name}: median {statistics.median(times):.0f} ms, longest {max(times):.0f} ms")


def case_traffic(b):
    """Pairing and 5 minutes of use, joined to the network and with TCP in both directions; before that the same
    without TCP. Only for a program with CYW_NET_BLUETOOTH."""
    b.fresh()
    b.join()
    print("---- joined, no traffic")
    use(b, pair(b), 60)
    b.fresh()
    stream = Stream(b.join())
    try:
        time.sleep(20)
        stream.measure("and only advertisements")
        print("---- with traffic")
        owner = pair(b)
        stream.measure("during pairing")
        use(b, owner, 300)
        stream.measure("during use")
        b.radio.ask("x")
        time.sleep(20)
        stream.measure("after the phone has left")
    finally:
        stream.close(b)


CASES = {name[5:]: f for name, f in globals().items() if name.startswith("case_")}


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("accessory", nargs="?")
    p.add_argument("radio", nargs="?")
    p.add_argument("cases", nargs="*")
    p.add_argument("--list", action="store_true")
    a = p.parse_args()
    if a.list or not a.radio:
        for name, f in CASES.items():
            print(f"{name:12}{f.__doc__ or ''}")
        return
    run(Accessory(a.accessory, a.radio), a.cases or CASES, CASES)


if __name__ == "__main__":
    main()
