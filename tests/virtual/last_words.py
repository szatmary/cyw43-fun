"""Does a run of air.py that fails show what its board said?   python tests/virtual/last_words.py [--board PROGRAM]"""
import argparse, pathlib, subprocess, sys

HERE = pathlib.Path(__file__).resolve().parent
CRASH = "kill -SEGV $(pgrep -P $PPID) && "  # the board is the other child of air.py
SAID = "virtual board 0, ", "Segmentation fault", "board 0 has ended by itself with 3"
CASES = (  # what the command does, exit code of the run, what must be in its output. None: it has to be empty
    ("the command waits", CRASH + "exec sleep 30", 1, SAID),
    ("the command fails at the same moment", CRASH + "exit 5", None, SAID),
    ("the command does not notice it", CRASH + "exit 0", 1, SAID),
    ("killed, it can say nothing", "kill -KILL $(pgrep -P $PPID) && exec sleep 30", 1, ("board 0 has ended by itself with -9",)),
    ("only the command fails", "exit 5", 5, None),
    ("all is well", "exit 0", 0, None))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--board", default=str(HERE.parents[1] / "build/virtual/board"), metavar="PROGRAM")
    a = p.parse_args()
    bad = 0
    for name, command, code, texts in CASES:
        r = subprocess.run([sys.executable, HERE / "air.py", "--board", a.board, "--", "sh", "-c", command], stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True, timeout=25)
        good = (r.returncode == code if code is not None else r.returncode != 0) and \
            (all(t in r.stdout for t in texts) if texts else not r.stdout)
        print("%-4s %s" % ("ok" if good else "FAIL", name), flush=True)
        if not good:
            print("exit code %d\n%s" % (r.returncode, r.stdout), flush=True)
            bad += 1
    print("FAILED" if bad else "ALL OK")
    sys.exit(bad > 0)


if __name__ == "__main__":
    main()
