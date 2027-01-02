"""A board whose program answers in lines over USB, for tests/homekit_board.py and tests/homekit_ble_board.py."""

import pathlib
import queue
import sys
import threading
import time
import traceback

import serial


def wifi():
    """Name and password of the network for tests"""
    lines = (pathlib.Path.home() / ".cyw43-test-wifi").read_text().splitlines()
    return lines[0], lines[1]


class Board:
    secrets = ()  # never printed

    def __init__(self, path):
        self.path, self.lines = path, queue.Queue()
        self.wifi_events = []  # (time, text), see tests/stream/board_net.h
        self.open()

    def open(self):
        end = time.time() + 20
        while True:
            try:
                self.serial = serial.Serial(self.path, 115200, exclusive=True, timeout=0.05)
                break
            except OSError:
                if time.time() > end:
                    raise
                time.sleep(0.2)
        self.reader = threading.Thread(target=self.listen, args=(self.serial,), daemon=True)
        self.reader.start()

    def listen(self, port):
        buffer = b""
        while True:
            try:
                buffer += port.read(max(1, port.in_waiting))
            except (OSError, TypeError):
                return
            *lines, buffer = buffer.split(b"\n")
            for line in lines:
                text = line.decode(errors="replace").strip()
                for secret in self.secrets:
                    text = text.replace(secret, "***")
                if text.startswith("wifi "):
                    self.wifi_events.append((time.time(), text[5:]))
                else:
                    self.lines.put(text)

    def command(self, text):
        self.serial.write(text.encode() + b"\n")

    def wait(self, *starts, seconds=10):
        """The next line that starts with one of these."""
        end = time.time() + seconds
        seen = []
        while time.time() < end:
            try:
                line = self.lines.get(timeout=max(0.01, end - time.time()))
            except queue.Empty:
                break
            if line.startswith(starts):
                return line
            seen.append(line)
        raise AssertionError(f"no {starts} from the board, but {seen[-5:]}")

    def gone(self, since, seconds=20):
        """Waits until the board has restarted after this moment. The PC notices that at its port, or not at all: then
        the port stays silent until it is opened again."""
        heard, seen = time.time(), []
        end = heard + seconds
        while time.time() < end:
            if not self.reader.is_alive() or time.time() > heard + 4:
                self.serial.close()
                self.reader.join()
                time.sleep(0.5)
                self.open()
                heard = time.time()
            try:
                line = self.lines.get(timeout=0.1)
            except queue.Empty:
                continue
            heard = time.time()
            seen.append(line)
            words = line.split()
            if words[:1] == ["ready"] and int(words[-2]) / 1000 < time.time() - since:
                return
        raise AssertionError(f"no restart, but {seen[-5:]}")

    def join(self):
        """Returns the address in the network."""
        self.secrets = wifi()
        self.command("n " + self.secrets[0])
        self.command("w " + self.secrets[1])
        line = self.wait("open", "not joined", "no stream", seconds=60).split()
        assert line[0] == "open", " ".join(line)
        return line[1]

    def restart(self, command="restart"):
        since = time.time()
        self.command(command)
        self.gone(since)
        return self.up()  # of the derived class: whether the accessory is paired

    def fresh(self):
        assert not self.restart("forget")

    def state(self):
        self.command("state")
        return dict(w.split("=") for w in self.wait("state").split()[1:])


def timed(call, *arguments):
    start = time.time()
    result = call(*arguments)
    return result, (time.time() - start) * 1000


def run(b, names, cases):
    failed = []
    try:
        for name in names:
            start = time.time()
            print(f"---- {name}", flush=True)
            try:
                cases[name](b)
                print(f"ok   {name}, {time.time() - start:.0f} s", flush=True)
            except Exception:  # the others can still tell something
                traceback.print_exc()
                print(f"FAIL {name}", b.state(), flush=True)
                failed.append(name)
    finally:  # also when it is stopped: no board carries the pairings of a test into the next one
        try:
            b.command("erase")
            assert b.wait("erased") == "erased 0"
        except Exception:
            traceback.print_exc()
            failed.append("the store of the board is not erased")
    sys.exit(f"failed: {failed}" if failed else 0)
