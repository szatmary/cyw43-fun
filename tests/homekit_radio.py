"""The board with the program of tests/homekit/radio: Bluetooth LE for the controllers that run on this PC."""

import struct
import time

import homekit_serial
from homekit_ble_controller import parse_air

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
