"""How many packets a message takes, written at once or in pieces:

    python tests/virtual/air.py -- tests/virtual/packets.py PORT

Each goes out after a pause, when the chip has little room listed for the Pico. A packet that is not full must still wait for the rest,
so that there are never more than the bytes need."""
import os, pathlib, sys

sys.path[:0] = [str(pathlib.Path(__file__).resolve().parents[1]), str(pathlib.Path(__file__).resolve().parent)]
import net
from control import Control

MSS = 1460


def main():
    d = net.Board(sys.argv[1], "~/.cyw43-test-wifi")
    air = Control(os.environ["CYW_AIR"])

    def packets(what, sizes, command, nodelay):
        fd, s = d.outgoing()
        d.do("option %d nodelay %d" % (fd, nodelay))
        before, total = air.ask("status").get("segments with data", 0), sum(sizes)
        d.start(command % fd)
        good = net.read(s, total) == net.pattern(1, total)
        d.good()
        n = air.ask("status")["segments with data"] - before
        net.ok("%d bytes %s%s" % (total, what, ", TCP_NODELAY" if nodelay else ""), good and n == -(-total // MSS), n, "packets")
        d.close(fd)

    for nodelay in (0, 1):
        for bytes in (100, 512, 600, MSS, 3000, 8000):
            packets("at once", [bytes], "send %%d %d 1" % bytes, nodelay)
        for sizes in ((60, 400, 20), (60, 1300, 20), (200, 2000, 100), (700, 700, 700, 700), (20, 7000, 900)):
            packets("in pieces of " + ", ".join(map(str, sizes)), sizes, "pieces %d 1 " + " ".join(map(str, sizes)), nodelay)
    d.end()
    sys.exit(net.bad > 0)


if __name__ == "__main__":
    main()
