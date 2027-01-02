"""New pairwise keys for a board while data goes both ways as fast as it can:

    python tests/virtual/air.py -- tests/virtual/new_keys.py PORT

The PC sends over TCP, and the board returns it. Meanwhile the access point gives new keys, one after the other. All the data has to
come back, and the board must not leave the network."""
import os, pathlib, random, socket, sys, time

sys.path[:0] = [str(pathlib.Path(__file__).resolve().parents[1]), str(pathlib.Path(__file__).resolve().parent)]
import net
from control import Control

BYTES, KEYS, PAUSE, LIMIT = 100000, 8, 0.1, 30
LOSES_LAST = "the last message lost each time"  # once: after four times the access point would throw the board out
CASES = {
    "nothing else": {},
    "20 % of the frames lost": dict(lost_to=20, lost_from=20),
    "packets lost": dict(drop=1),
    LOSES_LAST: {},
    "the numbers of the old key go on": dict(numbers_go_on=100),
}
DATA = random.Random(1).randbytes(BYTES)


def new_keys(air, loses_last, seconds):
    """-> how long it took, None = the access point did not get the last message"""
    def given():
        return air.ask("status")["pair keys"]
    had, began = given(), time.monotonic()
    air.ask("set", no_message_4=100 * loses_last)
    air.ask("pair_keys")
    if loses_last:
        time.sleep(0.5)  # it repeats its question after 1 s
        air.ask("set", no_message_4=0)
    while time.monotonic() < began + seconds:
        if given() > had:
            return time.monotonic() - began
        time.sleep(0.01)
    return None


def both_ways(d, air, name, trouble):
    leases = air.ask("status")["leases"]
    listener, port = d.listener()
    s = d.peer()
    s.connect((d.ip, port))
    s.settimeout(LIMIT)
    d.start("serve %d 1" % listener, 300)
    done = []

    def send():
        sent = 0
        while not done:
            s.sendall(DATA)
            sent += BYTES
        s.shutdown(socket.SHUT_WR)
        return sent

    def receive():
        got, last, longest = 0, time.monotonic(), 0
        while part := s.recv(65536):
            longest, last = max(longest, time.monotonic() - last), time.monotonic()
            at = got % BYTES
            if part != (DATA * 2)[at:at + len(part)]:
                raise net.Failed("wrong data at %d" % got)
            got += len(part)
        return got, longest
    sender, receiver = net.go(send), net.go(receive)
    air.ask("set", **trouble)
    times = []
    for _ in range(KEYS):
        time.sleep(PAUSE)
        times.append(new_keys(air, name == LOSES_LAST, 5))
    time.sleep(PAUSE)
    air.ask("set", **dict.fromkeys(trouble, 0))
    done.append(True)
    try:
        sent, (got, longest) = sender.result(), receiver.result()
        net.ok(name, got == sent and None not in times and air.ask("status")["leases"] == leases,
               "%d KB there and back, longest gap %.0f ms" % (got // 1000, 1000 * longest))
    except OSError as e:
        net.ok(name, False, e)
    s.close()
    d.finish()
    d.clean()


def main():
    d = net.Board(sys.argv[1], "~/.cyw43-test-wifi")
    air = Control(os.environ["CYW_AIR"])
    for name, trouble in CASES.items():
        both_ways(d, air, name, trouble)
    d.end()
    sys.exit(net.bad > 0)


if __name__ == "__main__":
    main()
