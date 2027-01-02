"""What can stop the traffic of a board, and what its radio counts then, to find out which of them a real failure was:

    python tests/virtual/air.py -- tests/virtual/stalls.py PORT [case ...]

The PC sends a small message every 5 ms, and the board returns it. After 1 s comes the trouble. For UDP and for TCP: the longest time
without an answer, how long after the end of the trouble the next one came, and what the board's command `radio` has counted."""
import os, pathlib, socket, sys, threading, time

sys.path[:0] = [str(pathlib.Path(__file__).resolve().parents[1]), str(pathlib.Path(__file__).resolve().parent)]
import net
from control import Control

EVERY, BEFORE, AFTER, LAST, SIZE = 0.005, 1.0, 3.0, 20.0, 100
SINCE_START = "off_ms good bad answered again rts cts rts_bad rts_again broken missing strange sent lost old wrong no_send joins keys".split()  # the others are values of now

air = Control(os.environ["CYW_AIR"])


def trouble(seconds, **values):
    def f(pause):
        air.ask("set", **values)
        time.sleep(seconds)
        air.ask("set", **dict.fromkeys(values, 0))
    return f


def repeated(command, times):
    def f(pause):
        for _ in range(times):
            air.ask(command)
            time.sleep(0.05)
    return f


def asleep(pause):
    """The access point believes that the board sleeps, until it hears from it. Not while an answer is on its way"""
    pause.set()
    time.sleep(0.2)
    air.ask("asleep")
    pause.clear()


def quiet(pause):
    """Nothing to do for the board, so it sleeps between the beacons"""
    pause.set()
    time.sleep(2)
    pause.clear()


def message_4_lost(pause):
    """New keys for the board, and the access point misses the last of the four messages"""
    air.ask("set", no_message_4=100)
    air.ask("pair_keys")
    time.sleep(0.5)
    air.ask("set", no_message_4=0)
    time.sleep(1)


CASES = {
    "nothing": lambda pause: None,
    "behind": trouble(1, behind=10),                 # 10 % of the frames come after the one that follows them
    "acks_some": trouble(1, unheard_to=30),          # the access point does not hear acknowledgements of the board
    "acks_none": trouble(1, unheard_to=100),
    "their_acks_none": trouble(1, unheard_from=100),  # the board does not hear those of the access point
    "deaf_1s": trouble(1, lost_to=100),              # the board hears nothing
    "deaf_3s": trouble(3, lost_to=100),
    "shifted": trouble(1, shifted=10),              # the DMA of the board brings them in the wrong place
    "headless": trouble(1, headless=10),            # the MAC of the board never announces their PLCP header
    "shrinks": trouble(1, shrinks=50),              # and counts bytes of them that it takes back
    "mute_1s": trouble(1, lost_from=100),            # nobody hears the board
    "group_keys": repeated("group_keys", 20),
    "pair_keys": repeated("pair_keys", 20),
    "message_4_lost": message_4_lost,
    "asleep": asleep,
    "quiet": quiet,
    "no_beacon_1s": trouble(1, no_beacon=100),
    "no_beacon_3s": trouble(3, no_beacon=100),
    "no_beacon_7s": trouble(7, no_beacon=100),
}


def traffic(s, is_tcp, disturb):
    """Returns (number sent, [(time, number) of what came back], when the trouble was over)"""
    came, sent, stop, pause = [], 0, threading.Event(), threading.Event()

    def receive():
        rest = b""
        while True:
            try:
                data = s.recv(65536)
            except TimeoutError:
                if stop.is_set() and (not is_tcp or time.monotonic() > over[0] + AFTER + LAST):
                    return
                continue
            if not data:
                return
            now, rest = time.monotonic(), rest + data
            while len(rest) >= SIZE:
                came.append((now, int.from_bytes(rest[:4], "big")))
                rest = rest[SIZE:]

    def steps():
        time.sleep(BEFORE)
        disturb(pause)
        over.append(time.monotonic())
    over = []
    s.settimeout(0.2)
    receiver, disturber = net.go(receive), net.go(steps)
    while not over or time.monotonic() < over[0] + AFTER:
        time.sleep(EVERY)
        if pause.is_set():
            continue
        try:
            s.send(sent.to_bytes(4, "big") + bytes(SIZE - 4))  # so little is sent as a whole
            sent += 1
        except TimeoutError:  # TCP: the window is full
            pass
    disturber.result()
    if is_tcp:  # what is missing may still come, until the end of the connection
        s.shutdown(socket.SHUT_WR)
    else:
        time.sleep(1)
    stop.set()
    receiver.result()
    return sent, came, over[0]


def radio(d):
    return {n: int(v) for n, v in d.values("radio").items()}


def measure(d, name, kind):
    fd = d.open("udp")
    d.do("sendto %d %s 9 1 1" % (fd, d.pc))  # the access point hears that the board is awake, whatever was before
    d.close(fd)
    before = radio(d)
    if kind == "tcp":
        listener, port = d.listener()
        s = d.peer()
        s.connect((d.ip, port))
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        d.start("serve %d 1" % listener, 60)
    else:
        fd, port = d.bound("udp")
        s = d.udp_peer()
        s.connect((d.ip, port))
        d.start("udp_echo %d 1000000 11000" % fd, 60)
    sent, came, over = traffic(s, kind == "tcp", CASES[name])
    answer = d.finish()
    after = radio(d)
    times = [t for t, _ in came]
    gap = max((b - a for a, b in zip(times, times[1:])), default=0)
    next_ = next((t - over for t in times if t > over), None)
    changed = {n: after[n] - before[n] if n in SINCE_START else after[n] for n in after}
    print("%-16s %s  longest gap %4.0f ms, %s, %d of %d did not come" % (
        name, kind, gap * 1000, "nothing after it" if next_ is None else "%3.0f ms after it" % (next_ * 1000),
        sent - len({n for _, n in came}), sent), flush=True)
    print("    ", *("%s=%d" % (n, v) for n, v in changed.items()), flush=True)
    if not answer.ok:
        print("     the board:", *answer.words, flush=True)
    d.clean()


def main():
    d = net.Board(sys.argv[1], "~/.cyw43-test-wifi")
    for name in sys.argv[2:] or CASES:
        for kind in "udp", "tcp":
            measure(d, name, kind)
    d.end()


if __name__ == "__main__":
    main()
