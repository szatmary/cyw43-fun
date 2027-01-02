"""The store in the flash on a board: python tests/store_board.py PORT, with the program store_board of tests/store.
Needs the Python package pyserial.

The Wi-Fi record is written, the board restarts, and it joins the network with what it kept; then the record is forgotten
and stays so after another restart. The name of the network is line 1 of ~/.cyw43-test-wifi, the password line 2; they
only go to the board over USB, and nothing of them is printed.

This is the one test that puts them into the flash of a board. They must not stay there: it forgets the record before
anything else and again at its end, also when a step fails or the test is stopped, and then lets the board look through
its whole flash for the password, and from the store on for the name. Only kill -9 or pulling the cable keep it from that; the next run
starts with the same cleaning."""

import signal
import sys
import time

import serial

import net


def opened(path):
    """The port of a board that answers, also right after its restart"""
    end = time.time() + 30
    while True:
        try:
            port = serial.Serial(path, 115200, timeout=1)
            port.write(b"hello\n")
            if b"store here" in port.read_until(b"store here\n"):
                return port
            port.close()
        except OSError:
            pass
        if time.time() > end:
            sys.exit("the board does not answer")
        time.sleep(0.5)


def ask(port, command, secret=b"", seconds=45):
    port.timeout = seconds
    port.write(command.encode() + b"\n" + secret)
    while True:
        line = port.readline().decode(errors="replace").strip()
        if line.startswith("store ") or not line:
            return line[6:]


def restarted(port, path):
    port.write(b"restart\n")
    port.close()
    time.sleep(2)
    return opened(path)


def cleaned(path, wifi):
    """Forgets the record and checks that the flash has nothing of it. On a port of its own, whatever happened before"""
    port = opened(path)
    net.note("before:", ask(port, "traces", wifi, seconds=120))  # more than 0: an earlier run left something
    net.ok("forgets", ask(port, "forget") == "forgotten")
    net.ok("nothing is kept", ask(port, "join") == "none")
    answer = ask(port, "traces", wifi, seconds=120)
    net.ok("the flash has neither the name nor the password", answer == "traces 0", answer)
    return port


def main():
    path, wifi = sys.argv[1], net.credentials("~/.cyw43-test-wifi")
    signal.signal(signal.SIGTERM, lambda *_: sys.exit("stopped"))
    port = cleaned(path, wifi)
    try:
        net.ok("keeps the network", ask(port, "keep", wifi) == "kept")
        answer = ask(port, "traces", wifi, seconds=120)
        net.ok("the search finds it now", answer.startswith("traces ") and answer != "traces 0", answer)
        port = restarted(port, path)
        answer = ask(port, "join")
        net.ok("joins after a restart with what it kept", answer == "joined", answer)
        net.ok("forgets", ask(port, "forget") == "forgotten")
        port = restarted(port, path)
        net.ok("nothing is kept after a restart", ask(port, "join") == "none")
    finally:
        port.close()
        cleaned(path, wifi).close()
    print("ALL OK" if not net.bad else "%d FAILED" % net.bad)
    sys.exit(net.bad > 0)


if __name__ == "__main__":
    main()
