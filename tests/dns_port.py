"""Port 53 of the PC for the tests that answer names themselves: one test at a time, the others wait."""
import errno, time

WAIT_S = 600  # a complete run of tests/tls.py takes about three minutes


def bind(s):
    end, told = time.time() + WAIT_S, False
    while True:
        try:
            s.bind(("", 53))  # macOS allows this port to everyone only without an address
            return
        except OSError as e:
            if e.errno != errno.EADDRINUSE or time.time() > end:
                raise
        if not told:
            print("--   waits for port 53, another test uses it", flush=True)
            told = True
        time.sleep(0.5)
