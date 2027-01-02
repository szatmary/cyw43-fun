"""Do runs of air.py at the same moment disturb each other?   python tests/virtual/at_once.py [--rounds N] [--end HOW] [--board PROGRAM]

Each round starts 8 of them, each with a board and tests/net.py. With --end 4 others run before, and end in a bad way: `term` or `kill`
is for their air.py, `board` kills only the board. They must leave nothing, or a program could find a board of the next round."""
import argparse, pathlib, signal, subprocess, sys, tempfile, time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
AT_ONCE, VICTIMS, MIDDLE_S, GONE_S = 8, 4, 4, 3


def start(board, out, *cases):
    return subprocess.Popen([sys.executable, HERE / "air.py", "--board", board, "--", ROOT / "tests/net.py", "PORT", *cases],
                            stdout=out, stderr=subprocess.STDOUT)


def below(pid):
    """What a run has started"""
    return [int(p) for p in subprocess.run(["pgrep", "-P", str(pid)], stdout=subprocess.PIPE, text=True).stdout.split()]


def name(pid):
    return subprocess.run(["ps", "-o", "command=", "-p", str(pid)], stdout=subprocess.PIPE, text=True).stdout.strip()


def spoil(board, how):
    """Ends some runs in the middle. Returns how many processes they had, and those that are left"""
    runs = [start(board, subprocess.DEVNULL, "tcp_client", "joins") for _ in range(VICTIMS)]
    time.sleep(MIDDLE_S)
    children = {p: name(p) for r in runs for p in below(r.pid)}
    for r in runs:
        if how == "board":
            for p in below(r.pid):
                if name(p).startswith(str(board)):
                    subprocess.run(["kill", "-KILL", str(p)])
        else:
            r.send_signal(signal.SIGTERM if how == "term" else signal.SIGKILL)
    for r in runs:
        r.wait()
    end = time.time() + (GONE_S if how == "kill" else 0)  # only then they have to notice it by themselves
    while (left := [n for p, n in children.items() if n and name(p) == n]) and time.time() < end:
        time.sleep(0.05)
    return len(children), left


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--rounds", type=int, default=3)
    p.add_argument("--end", choices=("term", "kill", "board"))
    p.add_argument("--board", type=pathlib.Path, default=ROOT / "build/virtual/board", metavar="PROGRAM")
    a = p.parse_args()
    bad = 0
    for _ in range(a.rounds):
        if a.end:
            count, left = spoil(a.board, a.end)
            bad += count != 2 * VICTIMS or bool(left)
            print("%s: %d processes, %d left" % (a.end, count, len(left)), *left, sep="\n     ", flush=True)
        logs = [tempfile.TemporaryFile("w+") for _ in range(AT_ONCE)]
        codes = [r.wait() for r in [start(a.board, log, "tcp_client") for log in logs]]
        for code, log in zip(codes, logs):
            log.seek(0)
            if code:
                print(log.read(), flush=True)
        bad += sum(c != 0 for c in codes)
        print("%d of %d runs good" % (codes.count(0), AT_ONCE), flush=True)
    print("FAILED" if bad else "ALL OK")
    sys.exit(bad > 0)


if __name__ == "__main__":
    main()
