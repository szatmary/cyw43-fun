"""The other side of tests/stream/board_stream.c."""

import socket
import threading
import time


class Stream:
    """TCP with the server of tests/homekit/board_stream.h, both directions as fast as they go."""

    PATTERN = bytes(i % 251 for i in range(251 + 4096))

    def __init__(self, host):
        self.socket = socket.create_connection((host, 5001), 60)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 8192)  # else much is only on its way
        self.sent = self.received = 0
        self.error, self.ends, self.pauses = None, False, []  # pauses: lines of the board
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
        line = ""
        while not line.startswith("stream"):
            line = b.wait("stream", "pause", seconds=30)
            if line.startswith("pause"):
                self.pauses.append(line.split()[1:])
        assert line.endswith("wrong=0"), line
        assert not self.error, self.error
