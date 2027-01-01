"""TCP next to Bluetooth LE: python tests/stream.py run NAME ACCESSORY [RADIO] and python tests/stream.py show.

ACCESSORY, a serial port, has the program stream_test of tests/stream. With Bluetooth in it, RADIO has the one of
tests/homekit/radio. Each round joins the network again and has all states one after another, in another order each
time, with bytes in both directions as fast as they go. `run` adds a line to the file for each state, `show` adds up the lines of each
channel, which tells the access points of a network apart, NAME and state. To compare programs, run them in turn: the air changes all the time. Needs cryptography and pyserial.
"""

import argparse
import collections
import json
import random
import socket
import struct
import time

import homekit_serial
from homekit_radio import Denied, Radio
from tcp_stream import Stream

LONG = 100, 250, 500, 1000, 2000, 5000  # ms


def resent_by_pc(s):
    """Packets that macOS has sent again on this connection"""
    TCP_CONNECTION_INFO = 0x106
    data = s.getsockopt(socket.IPPROTO_TCP, TCP_CONNECTION_INFO, 200)
    return struct.unpack_from("<Q", data, 56 + 6 * 8)[0]


class Board(homekit_serial.Board):
    def __init__(self, path, radio):
        super().__init__(path)
        self.wait("ready 0,", seconds=20)
        self.host, self.radio = self.join(), None
        if radio:
            self.radio = Radio(radio)
            self.radio.start(self.state()["address"])

    def drop(self):
        try:
            self.radio.ask("x")
            self.radio.other("disconnected")
        except Denied:  # there was no connection
            pass
        self.radio.others = []

    def advertise(self, on):
        self.command(f"le {on:d}")
        assert self.wait("le ") == "le 0"

    def connect(self):
        self.radio.ask("c")
        return self.radio.ask("s")[0]  # the first service


def quiet(b, until):
    time.sleep(max(0, until - time.time()))


def reads(b, until):
    """One connection, in use all the time"""
    b.connect()
    while time.time() < until:
        b.radio.ask("s")
    b.drop()


def connections(b, until):
    """One connection after another"""
    while time.time() < until:
        try:
            b.connect()
        except Denied:  # some fail to begin
            pass
        b.drop()


STATES = {  # advertises, drops so many of 256 frames in each direction, and what the radio does
    "no LE": (0, 0, quiet),
    "advertising": (1, 0, quiet),
    "connected": (1, 0, reads),
    "connections": (1, 0, connections),
    "lossy": (0, 3, quiet),
}
ALONE = "no LE", "lossy"  # without the radio


def measure(b, state, seconds):
    advertises, loss, work = STATES[state]
    if b.radio:
        b.drop()
        b.advertise(advertises)
    before = b.state()
    b.command(f"loss {loss}")
    b.wait("loss 0")
    stream = Stream(b.host)
    start = time.time()
    work(b, start + seconds)
    seconds = time.time() - start
    sent, received, pc = stream.sent, stream.received, resent_by_pc(stream.socket)
    while not b.lines.empty():
        line = b.lines.get()
        if line.startswith("pause"):
            stream.pauses.append(line.split()[1:])
    stream.close(b)
    b.command("loss 0")
    b.wait("loss 0")
    after = b.state()
    counts = {k: int(after[k]) - int(before[k]) for k in after if k not in ("address", "longest_rto", "rssi", "channel", "rate", "access_point")}
    return {"seconds": seconds, "to_board": sent, "to_pc": received, "resent_by_pc": pc, "pauses": stream.pauses,
            "longest_rto": int(after["longest_rto"]), "rssi": int(after["rssi"]),
            **{k: after[k] for k in ("channel", "rate", "access_point")}, **counts}  # fmt: skip


def run(a):
    b = Board(a.accessory, a.radio)
    for i in range(a.rounds):
        if i:  # perhaps another access point
            b.host = b.join()
        states = list(a.states or (STATES if b.radio else ALONE))
        random.shuffle(states)
        for state in states:
            line = {"name": a.name, "state": state, **measure(b, state, a.seconds)}
            print(line, flush=True)
            with open(a.file, "a") as f:
                f.write(json.dumps(line) + "\n")


def show(a):
    groups = collections.defaultdict(list)
    for line in open(a.file):
        line = json.loads(line)
        groups[f"channel {line['channel']}", line["name"], line["state"]].append(line)
    print(f"{'':34} {'min':>5} KB/s in, out  pauses/min of at least {', '.join(map(str, LONG))} ms; longest; waited")
    for (channel, name, state), lines in sorted(groups.items()):
        seconds = sum(x["seconds"] for x in lines)
        total = lambda key: sum(x[key] for x in lines)
        print(f"{channel + ', ' + name + ', ' + state:34} {seconds / 60:5.1f} {total('to_board') / seconds / 1000:6.0f} {total('to_pc') / seconds / 1000:4.0f}")
        for way in "in", "out":
            ms = [int(p[1]) for x in lines for p in x["pauses"] if p[0] == way]
            counts = " ".join(f"{sum(m >= limit for m in ms) * 60 / seconds:6.1f}" for limit in LONG)
            print(f"    {way:3} {counts}  {max(ms, default=0):6}  {sum(ms) / seconds / 10:3.0f} %")
        keys = "timeouts resent_fast resent_by_pc no_room no_send frames_out air_frames air_resent air_failed".split()
        print("   ", ", ".join(f"{k} {total(k)}" for k in keys), f"longest_rto {max(x['longest_rto'] for x in lines)}",
              "rssi", sorted(x["rssi"] for x in lines)[len(lines) // 2])  # fmt: skip


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--file", default="stream.jsonl")
    commands = p.add_subparsers(required=True)
    r = commands.add_parser("run")
    r.add_argument("name")
    r.add_argument("accessory")
    r.add_argument("radio", nargs="?")
    r.add_argument("--rounds", type=int, default=1)
    r.add_argument("--seconds", type=int, default=40)
    r.add_argument("--states", nargs="+", choices=STATES)
    r.set_defaults(do=run)
    commands.add_parser("show").set_defaults(do=show)
    a = p.parse_args()
    a.do(a)


if __name__ == "__main__":
    main()
