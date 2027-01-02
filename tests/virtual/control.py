"""Commands for a running air of virtual boards:  python tests/virtual/control.py FOLDER command [name=value ...]

    set lost_to=5 lost_from=5 ...   trouble, see Trouble in radio.py
    status                          what was counted
    group_keys, pair_keys           new keys for the frames to everybody, or for each board
    off, on                         the access point goes away without a word, and comes back
    signal dbm=-70                  how strong the boards hear the access point
    goodbye                         somebody else tells all boards that they are thrown out
    fake on=1                       the access point is somebody else's: it says that it is there, and answers nothing more
    channel to=1 beacons=3 frame=0  the access point goes to another channel, and so many beacons say it before. frame: and a frame of its own
    beacon times=5 early_ms=50 channel=1   somebody else sends beacons in the name of the access point, which say that it changes its channel
    goodbye_all forged=1            a goodbye to everybody with a proof (WPA3), or with a wrong one
    throw_out reason=2              all boards, with a message
    asleep                          the access point believes it of all boards, until the next frame from one
    rts us=300 more=0 hidden=0 stranger=0   for all boards, see ask() in radio.py
    junk                            for all boards, a packet without encryption
    beacon times=1 early_ms=5 interval=100 dbm=-40  forged ones before the next of the access point
    ping to=192.0.2.10              a board
    mac to=192.0.2.10               its hardware address, or "no entry"

With `air.py --point` there are more access points: point=1 is the second one, for all commands about one; without it the first."""
import json, os, socket, sys


class Control:
    """A connection with the air. What it has bound is free again when it closes"""

    def __init__(c, folder):
        c.s = socket.socket(socket.AF_UNIX)
        c.s.settimeout(30)
        c.s.connect(os.path.join(folder, "control"))
        c.lines = c.s.makefile("rw")

    def ask(c, command, **values):
        c.lines.write(json.dumps(dict(values, command=command)) + "\n")
        c.lines.flush()
        answer = json.loads(c.lines.readline())
        if "error" in answer:
            raise ValueError(answer["error"])
        return answer

    def close(c):
        c.lines.close()
        c.s.close()


def main():
    if len(sys.argv) < 3 or any("=" not in a for a in sys.argv[3:]):
        sys.exit(__doc__)
    try:
        answer = Control(sys.argv[1]).ask(sys.argv[2], **dict(a.split("=", 1) for a in sys.argv[3:]))
    except ValueError as e:
        sys.exit(str(e))
    for name, value in answer.items():
        print("%-40s %s" % (name, value))
    sys.exit(None in answer.values())


if __name__ == "__main__":
    main()
