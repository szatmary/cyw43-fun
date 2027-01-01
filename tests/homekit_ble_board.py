"""HomeKit over Bluetooth LE between two boards: python tests/homekit_ble_board.py ACCESSORY RADIO [case ...], the two
serial ports. ACCESSORY has the program homekit_ble_board of tests/homekit, RADIO the one of tests/homekit/radio; the
controller runs on this PC. The radio only works with the address of ACCESSORY. Needs cryptography and pyserial.

Each case starts with an accessory that nobody has paired. --list shows the cases.
"""

import argparse
import random
import socket
import statistics
import struct
import threading
import time

import homekit_serial
from homekit_ble_controller import Link, broadcast, parse_air, regular, resume, session_of
from homekit_controller import Controller, Refused, add_pairing, list_pairings
from homekit_saving import saving_fails
from homekit_serial import run, timed

CODE = "482-17-593"
LAMP, LEVEL, HUE, TEMPERATURE = range(4)  # accessory.h
ON, BRIGHTNESS, NAME = (0x43, 0x25), (0x43, 0x08), (0x3E, 0x23)
SERVICE_NUMBER = "e604e95da759481787d3aa005083a0d1"
NUMBER = "dc46f0fe81d24616b5d96abdd796939a"
APPLE = "-0000-1000-8000-0026bb765291".replace("-", "")


class Denied(Exception):
    """An error of GATT, or the connection has ended."""


class Radio(homekit_serial.Board):
    def start(self, address):
        end = time.time() + 20
        while True:
            try:
                self.ask("a " + address)
                return
            except Denied:
                assert time.time() < end, "the radio does not start"
                time.sleep(0.3)

    def ask(self, command, seconds=15):
        """The lines of the answer. What comes at any time goes to `others`."""
        self.others = [*getattr(self, "others", []), *self.pending()]
        self.command(command)
        out = []
        while True:
            line = self.wait("", seconds=seconds)
            kind, *rest = line.split()
            if kind == "done":
                if rest != ["00"]:
                    raise Denied(rest[0])
                return out
            if kind in ("indication", "disconnected", "air"):
                self.others.append(line)
                if kind == "disconnected" and command[0] in "shdrw":
                    raise Denied(line)
            else:
                out.append(rest)

    def pending(self):
        out = []
        while not self.lines.empty():
            out.append(self.lines.get())
        return out

    def other(self, kind, seconds=5):
        """The next one of this kind, without what came before it."""
        end = time.time() + seconds
        while True:
            self.others += self.pending()
            while self.others:
                line = self.others.pop(0)
                if line.startswith(kind):
                    return line.split()[1:]
                if line.startswith("disconnected"):
                    raise Denied(line)
            assert time.time() < end, f"no {kind}"
            time.sleep(0.002)

    # ---- For Link()

    def discover(self):
        """Fills numbers, {(service type, type): (service iid, iid)}, and handles, {iid: (value, its setup)}."""
        self.numbers, self.handles = {}, {}
        for first, last, uuid in self.ask("s"):
            if not uuid.endswith(APPLE):
                continue
            service = None
            for value, end, _, kind in self.ask(f"h {first} {last}"):
                if kind == SERVICE_NUMBER:
                    service = struct.unpack("<H", self.get(value))[0]
                    continue
                more = {u: h for h, u in self.ask(f"d {value} {end}")}
                iid = struct.unpack("<H", self.get(more[NUMBER]))[0]
                setup = next((h for u, h in more.items() if u.startswith("00002902")), None)
                self.numbers.setdefault((int(uuid[:8], 16), int(kind[:8], 16)), (service, iid))
                self.handles[iid] = value, setup

    def get(self, handle):
        return b"".join(bytes.fromhex(line[0]) for line in self.ask(f"r {handle}") if line)

    def read(self, iid):
        return self.get(self.handles[iid][0])

    def write(self, iid, data):
        self.ask(f"w {self.handles[iid][0]} {data.hex()}")

    def subscribe(self, iid):
        self.ask(f"w {self.handles[iid][1]} 0200")

    def event(self, iid, seconds=5):
        assert self.other("indication", seconds)[0] == self.handles[iid][0]

    def air(self, fits=lambda data: True, seconds=10):
        """The next advertisement that fits, with its signal"""
        self.pending()
        self.others = []
        self.ask("l 1")
        try:
            end = time.time() + seconds
            while time.time() < end:
                *data, signal = self.other("air", seconds)
                data = bytes.fromhex("".join(data))  # a scan response can be empty
                if 0xFF in parse_air(data) and fits(data):
                    return data, int(signal)
            raise AssertionError("no such advertisement")
        finally:
            self.ask("l 0")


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

    def join(self):
        """Returns the address in the network."""
        self.secrets = homekit_serial.wifi()
        self.command("n " + self.secrets[0])
        self.command("w " + self.secrets[1])
        line = self.wait("open", "not joined", "no stream", seconds=60).split()
        assert line[0] == "open", " ".join(line)
        return line[1]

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

    def secured(self, owner):
        """A connection with pair-verify. Bluetooth itself may fail to begin one (reason 3e: the first packets got lost),
        then it tries again like a phone; `lost` counts that."""
        while True:
            c = self.connect()
            try:
                owner.verify(c)
                return c
            except Denied as e:
                reason = str(e).split()[-1] if "disconnected" in str(e) else self.radio.other("disconnected")[0]
                if reason != "3e":
                    raise Denied(f"disconnected {reason}") from e
                self.lost += 1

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
        c = b.connect()
        times.append(timed(owner.verify, c)[1])
    print(f"pair-verify: median {statistics.median(times):.0f} ms, longest {max(times):.0f} ms")
    times, session = [], session_of(c.shared)
    for _ in range(5):
        shared = c.shared
        c = b.connect()
        session, ms = timed(resume, c, shared, session)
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


class Stream:
    """TCP with the server of tests/homekit/board_stream.h, both directions as fast as they go."""

    PATTERN = bytes(i % 251 for i in range(251 + 4096))

    def __init__(self, host):
        self.socket = socket.create_connection((host, 5001), 60)
        self.sent = self.received = 0
        self.error, self.ends = None, False
        self.moved, self.pause = {}, {}  # of each direction: last time, longest time without bytes
        self.threads = [threading.Thread(target=self.guard, args=(f,)) for f in (self.send, self.receive)]
        for t in self.threads:
            t.start()
        self.measure()

    def guard(self, move):
        try:
            while not self.ends:
                move()
        except Exception as e:
            if not self.ends:
                self.error = self.error or e

    def count(self, direction):
        now = time.time()
        self.pause[direction] = max(self.pause.get(direction, 0), now - self.moved.get(direction, now))
        self.moved[direction] = now

    def send(self):
        at = self.sent % 251
        self.sent += self.socket.send(self.PATTERN[at : at + 4096])
        self.count("out")

    def receive(self):
        data = self.socket.recv(4096)
        at = self.received % 251
        if self.ends and not data:
            return
        assert data and data == self.PATTERN[at : at + len(data)], "other bytes than the board has sent"
        self.received += len(data)
        self.count("in")

    def measure(self, name=None):
        """Throughput since the last call"""
        assert not self.error, self.error
        now = time.time(), self.sent, self.received
        if name:
            seconds, sent, received = (a - b for a, b in zip(now, self.last))
            print(f"TCP {name}: {sent / seconds / 1000:.0f} KB/s to the board, {received / seconds / 1000:.0f} KB/s back,"
                  f" longest pause {self.pause['out']:.1f} and {self.pause['in']:.1f} s")
        self.last, self.pause = now, {"out": 0, "in": 0}

    def close(self, b):
        self.ends = True
        self.socket.shutdown(socket.SHUT_WR)
        for t in self.threads:
            t.join()
        self.socket.close()
        line = b.wait("stream")
        assert line.endswith("wrong=0"), line
        assert not self.error, self.error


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
