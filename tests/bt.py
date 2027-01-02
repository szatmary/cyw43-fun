"""The PC side of the Bluetooth tests; needs Bluetooth in the PC. bt.py PORT echo   with tests/bt_echo on the board"""

import os, re, socket, sys, threading, time
import serial

bad = 0


def ok(name, good, *info):
    global bad
    bad += not good
    print("%-7s %s" % ("ok" if good else "FAILED", name), *info, flush=True)


def log(s, sec, want=None):  # lines the board prints
    t = time.time()
    o = []
    while time.time() - t < sec:
        l = s.readline().decode(errors="replace").strip()
        if l:
            o.append(l)
        if want and re.search(want, l):
            return l
    return None if want else o


def rf(
    addr, wait=15, tries=3
):  # the first call after a reset of the board may still meet the old link of the PC
    for i in range(tries - 1):
        try:
            return rf(addr, wait, 1)
        except OSError as e:
            print("        not connected:", e)
            time.sleep(2)
    k = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_STREAM, socket.BTPROTO_RFCOMM)
    k.settimeout(wait)
    k.connect((addr, 1))
    return k


def echo(s, addr, size=300000):
    for turn in range(2):
        t = time.time()
        k = rf(addr)
        t1 = time.time()
        d = os.urandom(size)
        got = bytearray()
        threading.Thread(target=k.sendall, args=(d,), daemon=True).start()
        while len(got) < size:
            x = k.recv(4096)
            if not x:
                break
            got += x
        t2 = time.time()
        k.close()
        ok(
            "echo of %d bytes" % size,
            bytes(got) == d,
            "connected in %.1f s, %.0f KB/s each way" % (t1 - t, size / (t2 - t1) / 1000),
        )
        time.sleep(1)
    s.reset_input_buffer()
    l = log(s, 4, r"echo \d+")
    m = re.findall(r"\d+", (l or "").partition("echo")[2])
    ok("the Wi-Fi CPU worked all the time", m and int(m[1]) > 10 and m[2] == "0", l)


if __name__ == "__main__":
    s = (
        None if sys.argv[1] == "-" else serial.Serial(sys.argv[1], 115200, exclusive=True, timeout=1)
    )  # "-" with the address as third argument: without the port
    if s:
        s.dtr = True
    addr = sys.argv[3] if len(sys.argv) > 3 else None
    if not addr:
        l = log(s, 6, r"^(?!00:00)[0-9A-F]{2}(:[0-9A-F]{2}){5}")
        addr = l and l[:17]
    if not addr:
        print(log(s, 3))
        sys.exit("no address; give it as the third argument")
    print("board", addr)
    echo(s, addr)
    print("ALL OK" if not bad else "%d FAILED" % bad)
    sys.exit(bad > 0)
