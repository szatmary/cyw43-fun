"""The store in the flash on a board: python tests/store_board.py PORT, with the program store_board of tests/store.
Needs the Python package pyserial.

The Wi-Fi record is written, the board restarts, and it joins the network with what it kept; then the record is forgotten
and stays so after another restart. The name of the network is line 1 of ~/.cyw43-test-wifi, the password line 2; they
only go to the board over USB."""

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


def main():
    path = sys.argv[1]
    port = opened(path)
    net.ok("forgets", ask(port, "forget") == "forgotten")
    net.ok("nothing is kept", ask(port, "join") == "none")
    net.ok("keeps the network", ask(port, "keep", net.credentials("~/.cyw43-test-wifi")) == "kept")
    port = restarted(port, path)
    answer = ask(port, "join")
    net.ok("joins after a restart with what it kept", answer == "joined", answer)
    net.ok("forgets", ask(port, "forget") == "forgotten")
    port = restarted(port, path)
    net.ok("nothing is kept after a restart", ask(port, "join") == "none")
    print("ALL OK" if not net.bad else "%d FAILED" % net.bad)
    sys.exit(net.bad > 0)


if __name__ == "__main__":
    main()
