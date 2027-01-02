"""Pairing between two Pico W: tests/wifi_bt on one, tests/wifi_bt/peer on the other.

CHIP and PEER are the serial ports: CHIP=/dev/... PEER=/dev/... python tests/wifi_bt/pair.py [case ...]
Needs pyserial.
"""

import os
import re
import sys
import time

import serial


class Board:
    def __init__(self, name, port):
        self.name, self.port, self.text, self.at = name, port, "", 0
        self.open()

    def open(self):
        self.s = serial.Serial(self.port, 115200, exclusive=True, timeout=0.02)
        self.s.dtr = True

    def restart(self):
        self.send("R")
        end = time.time() + 10
        try:
            while time.time() < end:
                self.s.read(4096)
            raise AssertionError(f"{self.name}: did not restart")
        except serial.SerialException:  # the old port is gone
            self.s.close()
        for _ in range(50):
            try:
                return self.open()
            except OSError:
                time.sleep(0.2)
        raise AssertionError(f"{self.name}: no serial port")

    def read(self):
        new = self.s.read(4096).decode(errors="replace")
        self.text += new
        return new

    def send(self, line):
        self.at = len(self.text)
        self.s.write(line.encode())

    def expect(self, pattern, seconds=10):  # from the last expected place on
        end = time.time() + seconds
        while True:
            for b in boards:
                b.read()
            m = re.compile(pattern).search(self.text, self.at)
            if m:
                self.at = m.end()
                return m
            if time.time() > end:
                raise AssertionError(f"{self.name}: no {pattern!r} in {self.text[self.at:][-600:]!r}")

    def never(self, pattern, seconds):
        end = time.time() + seconds
        while time.time() < end:
            for b in boards:
                b.read()
        m = re.compile(pattern).search(self.text, self.at)
        assert not m, f"{self.name}: {m[0]}"


def order(line, answer, seconds=10):
    chip.send(line)
    chip.expect(answer, seconds)
    chip.expect("END")


def start(io, again=False):
    chip.restart()
    order(str(io), "io")
    order("b", r"start: 0")
    chip.at = chip.text.rindex("start: 0")
    chip.expect("ok: GATT server")
    address = chip.expect("address ([0-9a-f:]{17})")[1]
    if again:  # the other side notices it by itself
        peer.expect("disconnected", 10)
    if len(boards) > 1:
        peer.send("@" + address.replace(":", "") + "\n")
        peer.expect("device " + address.upper())
    if not again:
        order("f", "forget: 0")
    order("a", "advertise: 0")


def connect():
    global lost
    for _ in range(3):
        peer.send("c\n")
        peer.expect(r"connected, error 0x00", 20)
        # 0x3e: the chip has not heard the request, which can happen on the radio
        if peer.expect(r"characteristics 3, error 0x00|disconnected, reason 0x3e")[0][0] == "c":
            chip.expect("connected: link")
            return
        lost += 1
    raise AssertionError("3 connections were not established")


def connect_again():
    """With the keys and no other pairing. The central side starts the encryption, as a phone does"""
    connect()
    peer.send("p\n")
    peer.expect("encrypted again, error 0x00")
    chip.expect(r"encrypted: link \d LE, error 0x00")
    assert "paired" not in chip.text[chip.text.rindex("connected: link") :]


def end():
    peer.send("x\n")
    peer.expect("disconnected")
    chip.expect("disconnected")


def try_pairing(chip_io, peer_io, good=True):
    """Both sides do what the user would do; a wrong passkey or "no" with good=False"""
    peer.send(f"i{peer_io}\n")
    peer.expect("io")
    connect()
    peer.send("r2\n")
    peer.expect(r"done, error 0x0[5f]")
    peer.send("p\n")
    a = b = None
    if chip_io and peer_io != 3:
        a = chip.expect(r"(show|compare|enter): link \d LE, .* passkey (\d{6})")
        b = peer.expect(r"(show|compare|enter)(?: (\d{6}))?\r")
        number = a[2] if a[1] != "enter" else b[2]
        if a[1] == "compare":
            assert a[2] == b[2], "different numbers"
            chip.send("y")
            peer.send("y\n" if good else "n\n")
        elif b[1] == "enter":
            peer.send(f"k{int(number) ^ (not good)}\n")
        else:
            chip.send("k%06d" % (int(number) ^ (not good)))
    return (a or [0, "just works"])[1]


def paired(authenticated):
    chip.expect(rf"paired: link \d LE, error 0x00, authenticated {int(authenticated)}", 20)
    peer.expect(r"paired, error 0x00")


def case_method(chip_io, peer_io, method):
    def run():
        start(chip_io)
        peer.send("f\n")
        got = try_pairing(chip_io, peer_io)
        assert got == method, got
        paired(method != "just works")
        secret(chip_io != 0)
        end()
        connect_again()
        secret(chip_io != 0)
        end()

    return run


def secret(allowed):
    peer.send("w2hidden\n")
    peer.expect("done, error 0x00" if allowed else "done, error 0x05")
    if allowed:
        chip.expect('encrypted characteristic: 6 bytes "hidden"')
        peer.send("r2\n")
        peer.expect('value 6 bytes "hidden"')
        peer.expect("done, error 0x00")


def case_data():
    """Needs the bond of the case before"""
    connect_again()
    peer.send("s1\n")
    peer.expect("done, error 0x00")
    for text in ("a", "hello", "x" * 150):
        peer.send(f"w0{text}\n")
        chip.expect(f'characteristic: {len(text)} bytes "{text}"')
        peer.expect(f'notification {len(text)} bytes "{text}"')
    peer.send("W200\n")  # longer than one packet may be: prepared writes
    chip.expect("characteristic: 200 bytes")
    peer.expect("done, error 0x00")
    peer.send("r1\n")
    peer.expect("value 200 bytes")
    peer.expect("done, error 0x00")
    peer.send("W201\n")
    peer.expect("done, error 0x0d")
    end()


def case_wrong():
    start(1)
    peer.send("f\n")
    for i in range(3):
        try_pairing(1, 2, good=False)
        chip.expect(r"paired: link \d LE, error 0x04")
        peer.expect("paired, error")
        peer.expect("disconnected", 3)
    peer.send("c\n")
    peer.expect(r"connected, error 0x00", 20)
    peer.expect("characteristics 3")
    peer.send("p\n")
    chip.expect(r"paired: link \d LE, error 0x09")
    peer.expect("disconnected", 3)
    print("   refused; waiting 61 s", flush=True)
    for _ in range(61):
        chip.never("FAILED", 1)
    try_pairing(1, 2)
    paired(True)
    end()


def case_restart():
    """The Pico and the chip start again: the keys come from the flash, the subscription too"""
    start(1)
    peer.send("f\n")
    try_pairing(1, 2)
    paired(True)
    peer.send("s1\n")
    peer.expect("done, error 0x00")
    chip.never("FAILED", 1.5)  # until the keys are in the flash
    start(1, again=True)
    connect_again()
    secret(True)
    peer.send("w0back\n")
    peer.expect('notification 4 bytes "back"')
    end()


def case_flash():
    """Needs no peer: the keys survive a restart, and a power cut while they are written"""

    def keys():
        chip.send("l")
        return chip.expect(r"bytes:(.*?), sum (\w+)")[0], chip.expect("END")

    start(1)
    order("w", r"test key \d+: 0")
    for _ in range(3):
        before = keys()[0]
        chip.restart()
        order("b", "start: 0")
        assert keys()[0] == before, (before, chip.text[-300:])
        order("w", r"test key \d+: 0")
    newest = keys()[0]
    assert newest != before
    order("c", "is cut")
    chip.restart()
    order("b", "start: 0")
    assert keys()[0] == before, "not the older copy"
    order("w", r"test key \d+: 0")
    after = keys()[0]
    chip.restart()
    order("b", "start: 0")
    assert keys()[0] == after == newest, (after, newest)


def case_no():
    start(2)
    peer.send("f\n")
    try_pairing(2, 1, good=False)
    chip.expect(r"paired: link \d LE, error 0x0c")
    peer.expect("disconnected", 3)


def case_lost_by_peer():
    start(1)
    peer.send("f\n")
    try_pairing(1, 2)
    paired(True)
    end()
    peer.send("f\n")
    try_pairing(1, 2)
    paired(True)
    secret(True)
    end()


def case_lost_by_chip():
    order("f", "forget: 0")
    connect()
    peer.send("p\n")
    m = peer.expect(r"encrypted again, error 0x(..)|paired, error 0x(..)")
    print("   the peer sees:", m[0])
    assert "0x00" not in m[0]
    chip.never("crash", 2)
    peer.send("f\n")
    peer.send("x\n")
    chip.expect("disconnected")
    try_pairing(1, 2)
    paired(True)
    end()


def serial_port(peer_io, chip_io, good=True):
    peer.send(f"i{peer_io}\n")
    peer.expect("io")
    peer.send("C\n")
    peer.expect("found", 15)
    peer.expect(r"service list: error 0x00, channel [1-9]", 20)
    a = chip.expect(r"(show|compare|enter): link \d classic, .* passkey (\d{6})")
    b = peer.expect(r"classic (show|compare|enter)(?: (\d{6}))?\r")
    if a[1] == "compare":
        assert a[2] == b[2], "different numbers"
        peer.send("y\n" if good else "n\n")
        chip.send("y")
    elif b[1] == "enter":
        peer.send(f"k{a[2]}\n")
    else:
        chip.send("k" + b[2])


def use_serial_port():
    peer.expect("serial port open", 20)
    chip.expect("serial port: fd")
    peer.send("thello\n")
    peer.expect('serial port 5 bytes "hello"')
    t = time.time()
    peer.send("T50000\n")
    peer.expect("echo of 50000 bytes, 0 wrong", 60)
    print(f"   50000 bytes there and back in {time.time() - t:.1f} s")
    peer.send("x\n")
    peer.expect("disconnected")
    chip.expect("disconnected")


def case_classic():
    start(2)
    order("o", "advertise off: 0")
    order("d", "discoverable: 0")
    peer.send("f\n")
    serial_port(1, 2)
    chip.expect(r"paired: link \d classic, error 0x00, authenticated 1")
    use_serial_port()
    peer.send("C\n")  # with the keys
    chip.expect(r"encrypted: link \d classic, error 0x00, authenticated 1", 20)
    use_serial_port()


def case_classic_no():
    peer.send("f\n")
    order("f", "forget: 0")
    serial_port(1, 2, good=False)
    chip.expect(r"paired: link \d classic, error 0x(?!00)")
    peer.expect("disconnected", 5)


def case_look():
    """Which side leaves a connection without encryption? Read its output, it always ends well"""
    start(1)
    peer.send("f\n")
    try_pairing(1, 2)
    paired(True)
    peer.send("s1\n")
    peer.expect("done, error 0x00")
    end()
    connect()
    for line in ("r2", "s1", "w0a", "p"):
        peer.send(line + "\n")
        chip.never("FAILED", 2)
    peer.send("w0b\n")
    chip.never("FAILED", 2)
    at = peer.text.rindex("connected, error")
    print("--- chip\n" + chip.text[chip.text.rindex("connected: link") :] + "--- peer\n" + peer.text[at:])
    end()


CASES = {
    "compare": case_method(2, 1, "compare"),
    "data": case_data,
    "show": case_method(1, 2, "show"),
    "enter": case_method(3, 0, "enter"),
    "just_works": case_method(0, 3, "just works"),
    "restart": case_restart,
    "flash": case_flash,
    "no": case_no,
    "lost_by_peer": case_lost_by_peer,
    "lost_by_chip": case_lost_by_chip,
    "wrong": case_wrong,
}
ONLY_WHEN_NAMED = {"look": case_look, "classic": case_classic, "classic_no": case_classic_no}

todo = [(name, (CASES | ONLY_WHEN_NAMED)[name]) for name in sys.argv[1:] or CASES]
chip = Board("chip", os.environ["CHIP"])
boards = [chip]
if "PEER" in os.environ:
    peer = Board("peer", os.environ["PEER"])
    boards.append(peer)
failed = lost = 0
for name, case in todo:
    at = [len(b.text) for b in boards]
    try:
        case()
        chip.send("h")
        longest, before = chip.expect(r"longest round (\d+) us, before the start was over (\d+) us").groups()
        chip.expect("END")
        print(f"ok: {name}, longest round {before} us during the last start, {longest} us after it", flush=True)
    except AssertionError as e:
        failed += 1
        print("FAILED:", name, e)
        for b, start_of in zip(boards, at):
            print(f"--- {b.name}\n{b.text[start_of:][-2500:]}", flush=True)
        if "PEER" in os.environ:
            peer.send("x\n")
        time.sleep(2)
print("connections that the chip has not heard:", lost)
order("h", "HCI in")
print(chip.text[chip.text.rindex("HCI in") - 90 :])
sys.exit(failed > 0)
