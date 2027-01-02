"""Sockets, pico/sockets:  python tests/net.py PORT [case ...]     with the program tests/net on the board
                          python tests/net.py --native [case ...]   the same commands with the sockets of this PC
The PC is the peer and has to be on the same network. The name of the network is line 1 of ~/.cyw43-test-wifi, the
password line 2; they only go to the board over USB. --list shows the cases."""

import argparse, array, collections, concurrent.futures, contextlib, functools, ipaddress, os, pathlib, pty, random
import socket, statistics, struct, subprocess, sys, tempfile, threading, time, zlib
import serial
import dns_port

HERE = pathlib.Path(__file__).resolve().parent
POLLIN, POLLOUT, POLLERR, POLLHUP, POLLNVAL = 1, 4, 8, 16, 32
BLOCK = 32768  # the most bytes in one call of send() or recv()
MB = 1 << 20
SIZES = (1, 2, 3, 100, 1459, 1460, 1461, 2920, 4096, 8191, 16384, 32768, 100000)

bad = 0
pool = concurrent.futures.ThreadPoolExecutor(64)
go = pool.submit


def ok(name, good, *info):
    global bad
    bad += not good
    print("ok  " if good else "FAIL", name, *info, flush=True)


def note(*text):
    print("    ", *text, flush=True)


class Failed(Exception):
    """A command did not end as it should"""


class Lost(Exception):
    """The program does not answer any more"""


# ---- The program under test -------------------------------------------------------------------------------------

Reply = collections.namedtuple("Reply", "ok us words")


class Device:
    """Runs the commands of tests/net/ops.h. Remembers the sockets a case opened, to close them after it"""

    udp_trouble = 0  # percent of the datagrams in each direction that the network loses or doubles on purpose

    def __init__(d):
        d.fds, d.peers, d.command, d.buffer = set(), [], None, b""

    def open_port(d, path):
        d.s = serial.Serial(path, 115200, exclusive=True, timeout=0.02, write_timeout=5)
        lost = d.command
        d.buffer, d.command = b"", None
        token = "%08x" % random.getrandbits(32)
        d.s.write(b"\ntext %s\n" % token.encode())
        end = time.time() + 10
        while not (line := d.line(end)).endswith(token):  # the rest of something before
            if lost:
                note("came too late for '%s': %s" % (lost, line))

    def line(d, end):
        while b"\n" not in d.buffer:
            if time.time() > end:
                raise Lost("no answer to '%s'" % d.command)
            try:
                d.buffer += d.s.read(max(1, d.s.in_waiting))
            except OSError as e:
                raise Lost("the port closed during '%s'" % d.command) from e
        line, d.buffer = d.buffer.split(b"\n", 1)
        return line.decode(errors="replace").strip()

    def start(d, command, limit=30, secret=b""):
        """Sends a command. The peer can work until finish()"""
        assert not d.command, "%s: still at %s" % (command, d.command)
        d.command, d.deadline = command, time.time() + limit + 5
        try:
            d.s.write(b"%d %s\n" % (limit, command.encode()) + secret)
        except OSError as e:
            raise Lost("the port closed before '%s'" % command) from e

    def finish(d):
        while True:
            line = d.line(d.deadline)
            words = line.split()
            if words and words[0] in ("OK", "FAIL"):
                d.command = None
                return Reply(words[0] == "OK", int(words[1]), words[2:])
            if line:
                note("|", line)

    def call(d, command, limit=30):
        d.start(command, limit)
        return d.finish()

    def good(d):
        """The answer to start(), which must be OK"""
        what = d.command
        r = d.finish()
        if not r.ok:
            raise Failed("%s: %s" % (what, " ".join(r.words)))
        return r

    def do(d, command, limit=30):
        d.start(command, limit)
        return d.good()

    def fails(d, command, *reasons, limit=30):
        """Checks that a command fails for one of the reasons"""
        r = d.call(command, limit)
        ok("%s: %s" % (command, " or ".join(reasons)), not r.ok and r.words[0] in reasons, *r.words, "%.1f ms" % (r.us / 1000))
        return r

    def values(d, command, limit=30):
        return dict(w.split("=", 1) for w in d.do(command, limit).words)

    def tell(d):
        """Shows what the radio, each connection and the memory of the chip are doing. The PC has nothing to show"""
        d.call("tell")

    # Sockets of the device
    def open(d, kind="tcp"):
        fd = int(d.do("socket " + kind).words[0])
        d.fds.add(fd)
        return fd

    def close(d, fd):
        d.fds.discard(fd)
        d.do("close %d" % fd)

    def bound(d, kind="tcp"):
        fd = d.open(kind)
        d.do("bind %d %s 0" % (fd, d.any))  # 0 = any free port
        return fd, int(d.do("sockname %d" % fd).words[1])

    def listener(d, backlog=4):
        fd, port = d.bound()
        d.do("listen %d %d" % (fd, backlog))
        return fd, port

    def accept(d, fd):
        r = d.do("accept %d" % fd)
        d.fds.add(int(r.words[0]))
        return int(r.words[0]), (r.words[1], int(r.words[2]))

    def room(d):
        """How many sockets can be opened, and why not one more"""
        fds = []
        while (r := d.call("socket tcp")).ok:
            fds.append(int(r.words[0]))
        for fd in fds:
            d.do("close %d" % fd)
        return len(fds), r.words[0]

    # Sockets of the PC
    def peer(d, kind=socket.SOCK_STREAM):
        s = socket.socket(socket.AF_INET, kind)
        s.settimeout(30)
        d.peers.append(s)
        return s

    def server(d, backlog=32):
        s = d.peer()
        s.bind((d.pc, 0))
        s.listen(backlog)
        return s

    def udp_peer(d):
        s = d.peer(socket.SOCK_DGRAM)
        s.bind((d.pc, 0))
        return s

    def echo(d, fd, count, silent_ms, limit):
        """Starts udp_echo for so many datagrams, or until none comes. With trouble only the last ends it: some come twice, and
        several in a row may not come at all"""
        if d.udp_trouble:
            count, silent_ms = 10 * count, 5000
        d.start("udp_echo %d %d %d" % (fd, count, silent_ms), limit)

    def may_miss(d, count, usual):
        """Of so many round trips. With trouble: what is likely, and three standard deviations"""
        p = 1 - (1 - d.udp_trouble / 100) ** 2
        return usual + count * p + 3 * (count * p * (1 - p)) ** 0.5

    def echoed(d, came=None):
        """A datagram socket of the device, and a peer that sends everything back until the case is over. came: gets them too"""
        s, fd = d.udp_peer(), d.open("udp")
        d.do("connect %d %s %d" % (fd, *s.getsockname()))

        def echo():
            s.settimeout(0.2)  # closing it does not end a recvfrom()
            while True:
                try:
                    data, address = s.recvfrom(2000)
                    if came is not None:
                        came.append(data)
                    s.sendto(data, address)
                except TimeoutError:
                    pass
                except OSError:  # closed
                    return
        go(echo)
        return fd

    def taken(d, server):
        s, _ = server.accept()
        s.settimeout(30)
        d.peers.append(s)
        return s

    # A connection: the socket of the device and the one of the PC
    def connect(d, server):
        fd = d.open()
        d.start("connect %d %s %d" % (fd, *server.getsockname()))
        s = d.taken(server)
        d.good()
        return fd, s

    def outgoing(d):
        return d.connect(d.server())

    def incoming(d):
        listener, port = d.listener()
        s = d.peer()
        s.connect((d.ip, port))
        fd, _ = d.accept(listener)
        d.close(listener)
        return fd, s

    def clean(d):
        for s in d.peers:
            s.close()
        d.peers.clear()
        for fd in sorted(d.fds):
            d.call("close %d" % fd)
        d.fds.clear()

    def forget(d):
        """After a restart nothing is open"""
        d.fds.clear()
        d.clean()


class Native(Device):
    """tests/net/ops.c as a program of this PC, behind a pseudo terminal in place of USB. All traffic stays in the PC"""

    native, ip, pc, any = True, "127.0.0.1", "127.0.0.1", "127.0.0.1"

    def __init__(d, wifi):
        super().__init__()
        d.folder = tempfile.TemporaryDirectory()
        d.program = os.path.join(d.folder.name, "net_native")
        subprocess.run(["clang", "-std=c11", "-Wall", "-Wextra", "-Wno-unused-parameter", "-Werror", "-g", "-O1",
                        "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-I", HERE / "net/native",
                        HERE / "net/native/main.c", HERE / "net/ops.c", "-o", d.program], check=True)
        d.launch()
        if wifi:
            d.start("join", secret=credentials(wifi))
            d.good()

    def launch(d):
        master, slave = pty.openpty()
        d.process = subprocess.Popen([d.program], stdin=master, stdout=master)
        os.close(master)
        d.open_port(os.ttyname(slave))
        os.close(slave)

    def recover(d):
        d.process.kill()
        d.process.wait()
        d.s.close()
        d.forget()
        d.launch()
        return "native"

    def check(d):
        """Errors in memory have ended the program already"""

    def end(d):
        d.s.close()
        d.process.kill()
        d.process.wait()
        d.folder.cleanup()


class Board(Device):
    native, any, second = False, "0.0.0.0", None

    def __init__(d, port, wifi):
        super().__init__()
        d.port, d.wifi = port, wifi
        d.open_port(port)
        d.attach()

    def attach(d):
        """Starts the stack and joins the network, if not done yet"""
        state = d.values("hello")
        note("board %(board)s, last reset by %(reset)s" % state)
        d.kind = state["board"]
        if state["started"] == "0":
            d.do("start")
        if d.values("info")["up"] == "0":
            d.join()
        d.ip = d.values("info")["ip"]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((d.ip, 9))  # sends nothing, only looks for the way
            d.pc = s.getsockname()[0]
        return state["reset"]

    def join(d, name=None, password=None):
        d.start("join", 100, credentials(d.wifi, name, password))
        note("joined in %.1f s" % (d.good().us / 1e6))

    def check(d):
        """Looks after a case if the program in the chip still works. If not, the board restarts"""
        r = d.call("memory")
        alive = r.ok and "lwip_assert=0" in r.words
        if not alive:
            ok("the chip works", False, *r.words)
            d.start("restart")
            d.recover()

    def recover(d):
        """Waits until the board is back after a restart by its watchdog"""
        d.s.close()
        d.forget()
        end = time.time() + 60
        while True:
            time.sleep(1)
            try:
                d.open_port(d.port)
                return d.attach()
            except (OSError, Lost):
                if time.time() > end:
                    raise
                d.s.close()

    def end(d):
        d.s.close()
        if d.second:
            d.second.end()


def credentials(path, name=None, password=None):
    """The two lines for the command join. name and password replace those of the file"""
    lines = [l.rstrip(b"\r") for l in pathlib.Path(path).expanduser().read_bytes().split(b"\n")]
    if len(lines) < 2 or not 1 <= len(lines[0]) <= 32 or len(lines[1]) > 64:
        raise SystemExit("%s: line 1 has to be the name of the network, line 2 the password" % path)
    return (name or lines[0]) + b"\n" + (password or lines[1]) + b"\n"


# ---- Data -------------------------------------------------------------------------------------------------------

@functools.lru_cache(64)
def pattern(seed, size):
    """The same bytes as pattern() in tests/net/ops.c"""
    words = array.array("I", ((i * 0x9E3779B1 + seed * 0x85EBCA6B) & 0xFFFFFFFF for i in range(size // 4 + 1)))
    return words.tobytes()[:size]


def crc(data):
    return "%08x" % zlib.crc32(data)


def read(s, size, chunk=65536, wait=0):
    """Exactly so many bytes, or fewer if the other side ends"""
    d = bytearray()
    while len(d) < size and (r := s.recv(min(chunk, size - len(d)))):
        d += r
        if wait:
            time.sleep(wait)
    return bytes(d)


def same(name, got, want, *info):
    at = next((i for i, (a, b) in enumerate(zip(got, want)) if a != b), min(len(got), len(want)))
    ok(name, got == want, *(info if got == want else ("%d of %d bytes, right up to %d" % (len(got), len(want), at),)))


def reset(s):
    """Ends a connection with RST"""
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    s.close()


def speed(size, us):
    return "%.0f KB/s" % (size / 1024 / (us / 1e6))


# ---- Cases ------------------------------------------------------------------------------------------------------

cases = {}


def case(f=None, board=False):
    """A test. board: it needs the board"""
    if f is None:
        return functools.partial(case, board=board)
    f.board = board
    cases[f.__name__] = f
    return f


@case
def errors(d):
    """errno of calls that cannot work"""
    d.fails("close 99", "EBADF")
    d.fails("recv 99 10", "EBADF")
    fd, port = d.bound()
    d.fails("recv %d 10" % fd, "ENOTCONN")
    d.fails("send %d 10 1" % fd, "ENOTCONN", "EPIPE")
    d.fails("peername %d" % fd, "ENOTCONN")
    d.fails("accept %d" % fd, "EINVAL")
    d.fails("bind %d %s 0" % (fd, d.any), "EINVAL")
    d.do("listen %d 2" % fd)
    other = d.open()
    d.fails("bind %d %s %d" % (other, d.any, port), "EADDRINUSE")
    d.close(fd)
    d.fails("close %d" % fd, "EBADF")
    fd, s = d.outgoing()
    d.fails("connect %d %s %d" % (fd, *s.getsockname()), "EISCONN")
    udp, port = d.bound("udp")
    d.fails("listen %d 2" % udp, "EOPNOTSUPP")
    d.fails("send %d 10 1" % udp, "EDESTADDRREQ", "ENOTCONN")
    other = d.open("udp")
    d.fails("bind %d %s %d" % (other, d.any, port), "EADDRINUSE")


@case
def options(d):
    """setsockopt() and getsockopt()"""
    for kind, names in (("tcp", ("reuse", "keepalive", "nodelay")), ("udp", ("reuse", "broadcast"))):
        fd = d.open(kind)
        for name in names:
            for value in "10":
                d.do("option %d %s %s" % (fd, name, value))
                r = d.call("option %d %s" % (fd, name))
                ok("%s %s is %s" % (kind, name, value), r.ok and r.words == [value], *r.words)


@case
def tcp_client(d):
    """The device connects; each size there and back"""
    fd, s = d.outgoing()
    me, other = d.do("sockname %d" % fd).words, d.do("peername %d" % fd).words
    ok("getsockname", (me[0], int(me[1])) == s.getpeername(), *me)
    ok("getpeername", (other[0], int(other[1])) == s.getsockname(), *other)
    for seed, size in enumerate(SIZES):
        d.start("push %d %d %d %d" % (fd, size, seed, size) if size > BLOCK else "send %d %d %d" % (fd, size, seed), 60)
        got = read(s, size)
        sent = int(d.good().words[0])
        back = go(s.sendall, got)
        d.do("pull %d %d %d %d" % (fd, size, seed, BLOCK), 60)
        back.result()
        ok("%d bytes there and back" % size, sent == size and got == pattern(seed, size), "sent", sent, "arrived", len(got))


@case
def pieces(d):
    """A message written in pieces, and room asked for before"""
    fd, s = d.outgoing()
    for seed, sizes in enumerate(((10, 20, 30), (1, 1459, 1), (100, 4000, 5), (700, 700, 700, 700), (3000, 0))):
        d.start("pieces %d %d %s" % (fd, seed, " ".join(map(str, sizes))))
        got = read(s, sum(sizes))
        d.good()
        ok("in pieces of %s bytes" % (sizes,), got == pattern(seed, sum(sizes)))
    for n in (600, 1460, 2000):
        d.do("option %d room %d" % (fd, n))
        r = d.do("poll 10000 %d:4" % fd)
        room, sent = int(d.do("room %d %d" % (fd, n)).words[0]), d.call("send %d %d 1 d" % (fd, n))
        ok("%d bytes fit at once when poll() says so" % n, r.words[0] == "1" and room >= n and sent.words == [str(n)], *r.words, room)
        ok("they arrive", read(s, n) == pattern(1, n))
    if not d.native:
        s.settimeout(1)
        for what, end in (("an empty send()", "send %d 0 1"), ("the end of sending", "shutdown %d 1")):
            d.do("send %d 100 1 m" % fd)
            try:
                early = s.recv(1)
            except TimeoutError:
                early = None
            d.do(end % fd)
            ok("they wait for %s" % what, early is None and read(s, 100) == pattern(1, 100))
        ok("and the end comes", s.recv(1) == b"")
        d.close(fd)
        fd, s = d.outgoing()
        d.do("send %d 100 1 m" % fd)
        d.close(fd)
        ok("closing sends them too", read(s, 100) == pattern(1, 100) and s.recv(1) == b"")
        r = d.call("option %d room 100000" % d.open())
        ok("more room than there can be", r.words[0] == "EINVAL", *r.words)


@case
def tcp_server(d):
    """The device accepts; each size on its own connection, both sides end it"""
    listener, port = d.listener()
    for seed, size in enumerate(SIZES):
        s = d.peer()
        s.connect((d.ip, port))
        fd, address = d.accept(listener)
        d.start("echo %d %d" % (fd, size // 3 % 5000 + 1), 60)
        sent = go(lambda: (s.sendall(pattern(seed, size)), s.shutdown(socket.SHUT_WR)))
        got = read(s, size)
        sent.result()
        d.good()
        d.close(fd)
        ok("%d bytes echoed" % size, got == pattern(seed, size) and s.recv(1) == b"" and address == s.getsockname(), *address)


LINE = 32  # clients that wait for a socket, TIP_HALF_OPEN in firmware/ip/tcpip.h
CHUNKS = (1460, 8192, BLOCK)


def one_way(d, chunks, limit=60, size=MB):
    """Large transfers from the device and to it, for each size of a call"""
    for chunk in chunks:
        fd, s = d.outgoing()
        d.start("push %d %d 7 %d" % (fd, size, chunk), limit)
        t = time.perf_counter()
        got = read(s, size)
        us = (time.perf_counter() - t) * 1e6
        d.good()
        same("%d KB from the device, %d a call" % (size >> 10, chunk), got, pattern(7, size), speed(size, us))
        sent = go(s.sendall, pattern(8, size))
        r = d.do("pull %d %d 8 %d" % (fd, size, chunk), limit)
        sent.result()
        ok("%d KB to the device, %d a call" % (size >> 10, chunk), True, speed(size, r.us))
        d.close(fd)


def both_ways(d, limit=60, size=MB):
    """A large transfer in both directions at once"""
    fd, s = d.incoming()
    sent = go(s.sendall, pattern(9, size))
    d.start("duplex %d %d 9 8192" % (fd, size), limit)
    got = read(s, size)
    r = d.good()
    sent.result()
    same("%d KB each way at once" % (size >> 10), got, pattern(9, size), speed(2 * size, r.us), "together")


@case
def bulk(d):
    """1 MB each way, checked, and its speed"""
    one_way(d, CHUNKS)
    both_ways(d)


@case
def latency(d):
    """Round trips, started by each side"""
    def echo(s):
        while r := s.recv(65536):
            s.sendall(r)

    for size in (1, 64, 1460):
        fd, s = d.incoming()
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        d.do("option %d nodelay 1" % fd)
        d.start("echo %d 4096" % fd, 60)
        times = []
        for i in range(200):
            t = time.perf_counter()
            s.sendall(pattern(i, size))
            if read(s, size) != pattern(i, size):
                raise Failed("round trip %d of %d bytes" % (i, size))
            times.append((time.perf_counter() - t) * 1000)
        s.shutdown(socket.SHUT_WR)
        d.good()
        d.close(fd)
        times.sort()
        ok("TCP %d bytes, from the PC" % size, True,
           "median %.2f ms, 95 %% %.2f ms, most %.2f ms" % (statistics.median(times), times[190], times[-1]))

        fd, s = d.outgoing()
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        d.do("option %d nodelay 1" % fd)
        done = go(echo, s)
        r = d.do("ping %d 200 %d" % (fd, size), 60)
        d.close(fd)
        done.result()
        ok("TCP %d bytes, from the device, us" % size, True, *r.words)
    came = []
    v = d.values("udp_ping %d 50 64 2000" % d.echoed(came), 110)
    lost = int(v["lost"]) > d.may_miss(50, 0)
    ok("UDP 64 bytes, from the device, us", not lost, *("%s=%s" % x for x in v.items()),
       "%d of 50 came to the PC" % len(came))
    if lost:
        d.tell()


@case
def lengths(d):
    """Our own radio: how often a frame goes on air must not depend on its length. At 24 Mb/s it grows by 4 us with each 12
    bytes, so ten in a row meet our looks at the radio, one in 10 us, in every way"""
    if not d.call("radio").ok:
        return note("only with our own radio")

    def sent():
        return int(d.values("radio")["sent"])
    fd, rounds, tries = d.echoed(), 20, collections.defaultdict(list)
    for _ in range(3):
        for symbols in [*range(8, 18), *range(115, 125)]:
            before = sent()
            d.do("udp_ping %d %d %d 1000" % (fd, rounds, 12 * symbols - 89), 60)  # the headers and the proof have 76 bytes
            tries[symbols].append((sent() - before) / rounds)
    for symbols, t in tries.items():
        ok("%d symbols" % symbols, min(t) < 2.5, "on air per frame:", *t)


@case
def half_close(d):
    """One direction ends, the other goes on"""
    fd, s = d.outgoing()
    s.sendall(pattern(1, 5000))
    s.shutdown(socket.SHUT_WR)
    d.do("pull %d 5000 1 1000" % fd)
    ok("recv() = 0 after the end", d.do("recv %d 10" % fd).words[0] == "0")
    ok("and again", d.do("recv %d 10" % fd).words[0] == "0")
    d.start("push %d 50000 2 4096" % fd)
    got = read(s, 50000)
    d.good()
    same("the device still sends", got, pattern(2, 50000))

    fd, s = d.incoming()
    d.do("send %d 3000 3" % fd)
    d.do("shutdown %d w" % fd)
    same("data before shutdown()", read(s, 3001), pattern(3, 3000))
    sent = go(s.sendall, pattern(4, 50000))
    d.do("pull %d 50000 4 4096" % fd)
    sent.result()
    ok("the device still receives", True)
    d.fails("send %d 1 1" % fd, "EPIPE")

    fd, s = d.outgoing()
    got = go(read, s, 20001)
    d.do("send %d 20000 5" % fd)
    d.close(fd)
    same("data before close()", got.result(), pattern(5, 20000))


@case
def peer_reset(d):
    """The PC ends a connection with RST"""
    fd, s = d.outgoing()
    reset(s)
    time.sleep(0.3)
    d.fails("recv %d 10" % fd, "ECONNRESET")
    d.fails("send %d 10 1" % fd, "EPIPE", "ECONNRESET", "ENOTCONN")
    fd, s = d.incoming()
    d.start("recv %d 10" % fd)
    time.sleep(0.3)
    reset(s)
    r = d.finish()
    ok("while recv() waits", not r.ok and r.words[0] == "ECONNRESET", *r.words)


@case
def peer_resets(d):
    """Resets while recv() waits, on each socket: none may look like a proper end. Whether that could happen depends on
    the address of the socket's status in the chip"""
    count = min(d.room()[0], 8)
    for place in range(count):
        others = [d.open() for _ in range(place)]
        got, used, rounds = collections.Counter(), set(), 150
        for i in range(rounds):
            fd, s = d.outgoing()
            used.add(fd)
            d.start("recv %d 10" % fd)
            time.sleep(0.005 + i % 50 / 50000)
            reset(s)
            r = d.finish()
            got["ok " + r.words[0] if r.ok else r.words[0]] += 1
            d.close(fd)
        ok("socket %s" % sorted(used), got == {"ECONNRESET": rounds}, dict(got))
        for fd in others:
            d.close(fd)


@case
def closed_peer(d):
    """send() after the PC has closed its socket"""
    fd, s = d.outgoing()
    s.close()
    end = time.time() + 15
    while (r := d.call("send %d 100 1" % fd)).ok and time.time() < end:
        time.sleep(0.05)
    ok("send() fails", not r.ok and r.words[0] in ("EPIPE", "ECONNRESET"), *r.words)


@case
def refused(d):
    """connect() to a port nobody listens on"""
    s = d.udp_peer()  # its number is free in TCP
    r = d.fails("connect %d %s %d" % (d.open(), *s.getsockname()), "ECONNREFUSED")
    ok("at once", r.us < 3e6, "%.3f s" % (r.us / 1e6))


@case
def connect_timeout(d):
    """connect() without any answer. Takes as long as the stack tries"""
    server = d.server(1)  # its queue gets full, then it does not answer SYN
    for _ in range(8):
        s = d.peer()
        s.setblocking(False)
        s.connect_ex(server.getsockname())
    time.sleep(0.5)
    r = d.fails("connect %d %s %d" % (d.open(), *server.getsockname()), "ETIMEDOUT", limit=300)
    note("after %.1f s" % (r.us / 1e6))


@case
def many(d):
    """All sockets in use"""
    count, why = d.room()
    for _ in range(25):  # what the case before has closed still says goodbye for a moment, and is a socket until then
        time.sleep(0.2)
        before, (count, why) = count, d.room()
        if count == before:
            break
    ok("sockets at once", count >= 4 and why in ("EMFILE", "ENFILE", "ENOBUFS", "ENOMEM"), count, why)
    server = d.server()
    pairs = [d.connect(server) for _ in range(count)]
    ok("one more", not d.call("socket tcp").ok)
    for i, (fd, s) in enumerate(pairs):
        d.do("send %d 1000 %d" % (fd, i))
        s.sendall(pattern(i + 100, 1000))
    good = 0
    for i, (fd, s) in reversed(list(enumerate(pairs))):
        good += read(s, 1000) == pattern(i, 1000) and d.call("pull %d 1000 %d 1000" % (fd, i + 100)).ok
    ok("each has its own data", good == count, good)
    pairs[0][1].close()
    d.close(pairs[0][0])
    time.sleep(0.5)
    ok("a socket again after close()", d.open() >= 0)
    d.clean()
    time.sleep(0.5)

    count = min(count - 1, 31)  # one listens; the most of the command serve
    listener, port = d.listener(count)
    together = threading.Barrier(count)

    def client(i):
        with socket.create_connection((d.ip, port), 30) as s:
            together.wait(30)
            sent = go(s.sendall, pattern(i, 20000))
            got = read(s, 20000)
            sent.result()
            return got == pattern(i, 20000)
    clients = [go(client, i) for i in range(count)]
    r = d.do("serve %d %d" % (listener, count), 90)
    good = sum(c.result() for c in clients)
    ok("%d connections to one server" % count, good == count and r.words[1:] == ["errors=0", "most=%d" % count], good, *r.words)


@case
def crowd(d):
    """More clients at once than sockets, and none closes its connection after the last byte"""
    count = 24
    listener, port = d.listener(count)
    together, done, results, late = threading.Barrier(count), threading.Event(), [], []
    end = time.time() + 120

    def connected():
        """A server without room says nothing, and macOS stops asking after 11 to 14 s"""
        while True:
            try:
                return socket.create_connection((d.ip, port), 60)
            except TimeoutError:
                if time.time() > end:
                    raise
                late.append(1)

    def client():
        at = "connect"
        try:
            together.wait(30)
            s = connected()
            d.peers.append(s)
            at = "data"
            seed = s.getsockname()[1]  # the device sees it too
            s.sendall(pattern(seed, 500))
            right = read(s, 20000) == pattern(seed + 1, 20000)
            at = "end"
            results.append("good" if right and s.recv(1) == b"" else "wrong")
        except OSError as e:
            results.append("%s: %s" % (at, e))
        done.wait(120)
    clients = [go(client) for _ in range(count)]
    try:
        while len(results) < count:
            if d.do("poll 200 %d:1" % listener).words[0] == "1":
                fd, address = d.accept(listener)
                if d.call("pull %d 500 %d 500" % (fd, address[1])).ok:
                    d.call("push %d 20000 %d 4096" % (fd, address[1] + 1))
                d.close(fd)
    finally:
        done.set()
    for c in clients:
        c.result()
    ok("%d clients get all their data, none is reset" % count, results == ["good"] * count,
       *("%d %s" % (n, r) for r, n in collections.Counter(results).items()), "%d asked again" % len(late))


@case(board=True)
def full_line(d):
    """More clients than sockets and places to wait: the next ones are told at once, and all others get their turn"""
    before = d.call("refused")
    if before.words == ["EOPNOTSUPP"]:
        return note("not in this build")
    listener, port = d.listener(4)
    s, refused, longest = [], 0, 0
    for _ in range(4 + LINE + 10):
        p, begin = d.peer(), time.time()
        try:
            p.connect((d.ip, port))
            p.sendall(pattern(len(s), 500))
            s.append(p)
        except ConnectionError:
            refused += 1
            longest = max(longest, time.time() - begin)
    # If the last message of somebody's handshake is still on its way, the next client finds a place that is gone when its own
    # handshake is complete. Then it is connected for a moment, and gets its reset after that
    end = time.time() + 1
    while len(s) > 4 + LINE and time.time() < end:
        gone = [p for p in s if p.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)]
        s, refused = [p for p in s if p not in gone], refused + len(gone)
    counted = int(d.do("refused").words[0]) - int(before.words[0])
    # The board refuses and counts each time that somebody asks. A Mac asks again after 75 ms without an answer, and if it has asked for
    # ECN and was refused, once more without ECN after 48 ms. So only quick refusals have to be as many as the clients
    right = counted == refused if longest < 0.04 else counted >= refused
    ok("4 are connected, %d wait, and 10 are refused at once" % LINE, len(s) == 4 + LINE and refused == 10 and right and longest < 1,
       len(s), refused, counted, "%.0f ms" % (longest * 1000))
    names, turns = [p.getsockname() for p in s], []
    for _ in s:
        fd, address = d.accept(listener)
        i = names.index(address)
        if d.call("pull %d 500 %d 500" % (fd, i)).ok:
            turns.append(i)
        d.close(fd)
    ok("all others get their turn and their data arrives, in order", turns == [*range(len(s))], turns)


@case(board=True)
def second_computer(d):
    """The PC has all places of the waiting line. The computer behind --second gets one all the same"""
    if not d.second:
        return note("needs a second board: --second PORT")
    before = d.call("refused")
    if before.words == ["EOPNOTSUPP"]:
        return note("not in this build")
    listener, port = d.listener(4)
    s = [d.peer() for _ in range(4 + LINE)]
    for p in s:
        p.connect((d.ip, port))
        time.sleep(0.02)
    fd = d.second.open()
    r = d.second.call("connect %d %s %d" % (fd, d.ip, port))
    ok("it can connect", r.ok, *r.words, "%.0f ms" % (r.us / 1000))
    d.second.do("push %d 500 %d 500" % (fd, 99))
    try:
        s[-1].settimeout(5)
        gone = s[-1].recv(1) == b""
    except ConnectionResetError:
        gone = True
    counted = int(d.do("refused").words[0]) - int(before.words[0])
    ok("the last one of the PC has lost its place, and no other", gone and counted == 1, gone, counted)
    for i, p in enumerate(s[:-1]):
        p.sendall(pattern(i, 500))
    turns = []
    for i in [*range(len(s) - 1), 99]:
        turn, _ = d.accept(listener)
        if d.call("pull %d 500 %d 500" % (turn, i)).ok:
            turns.append(i)
        d.close(turn)
    ok("all others get their turn, and it gets the last one", len(turns) == len(s), turns)


@case(board=True)
def http_crowd(d):
    """A web server with more clients at once than sockets, and none closes its connection: nobody may be forgotten"""
    count, each = 20, 8
    if d.call("http_get x").words[0] == "USAGE":
        return note("not in this build")
    waits, bad = [], []

    def client(i):
        for k in range(each):
            path = b"/%d/%d" % (i, k)
            begin = time.time()
            try:
                s = socket.create_connection((d.ip, 80), 60)
                d.peers.append(s)
                s.settimeout(60)
                s.sendall(b"GET %s HTTP/1.1\r\nHost: x\r\n\r\n" % path)
                reply = b""
                while not reply.endswith(path) and (more := s.recv(4096)):
                    reply += more
                if not reply.endswith(path):
                    bad.append("end")
            except OSError as e:
                bad.append(type(e).__name__)
            waits.append(time.time() - begin)
    server = d.do("http_listen 80").words[0]  # before the first client comes
    d.start("http_serve %s %d" % (server, count * each), 120)
    for c in [go(client, i) for i in range(count)]:
        c.result()
    waits.sort()
    ok("%d requests of %d clients" % (count * each, count), not bad, *("%d %s" % (n, r) for r, n in collections.Counter(bad).items()),
       "median %.2f s, longest %.2f s" % (waits[len(waits) // 2], waits[-1]))
    if bad:  # the server still waits for the rest
        note("who has its address:", subprocess.run(["arp", "-n", d.ip], capture_output=True, text=True).stdout.strip())
        raise Failed("requests are missing")
    d.good()


@case
def backlog(d):
    """Connections before accept()"""
    listener, port = d.listener(3)
    s = [d.peer() for _ in range(3)]
    for i, p in enumerate(s):
        p.connect((d.ip, port))
        p.sendall(pattern(i, 500))
    time.sleep(0.5)
    good = 0
    for i, p in enumerate(s):
        fd, address = d.accept(listener)
        good += address == p.getsockname() and d.call("pull %d 500 %d 500" % (fd, i)).ok
    ok("3 wait in order with their data", good == 3, good)
    d.clean()

    listener, port = d.listener(1)

    def client(i):
        end = time.time() + 30
        while time.time() < end:
            # Without room some systems reset a connection, others let it wait, and macOS sometimes forgets it
            with contextlib.suppress(ConnectionError, TimeoutError), socket.create_connection((d.ip, port), 30) as s:
                s.sendall(pattern(i, 500))
                if got := read(s, 500):
                    return got == pattern(i, 500)
            time.sleep(0.3)
        return False
    clients = [go(client, i) for i in range(4)]
    time.sleep(2)
    while not all(c.done() for c in clients):
        if d.do("poll 200 %d:1" % listener).words[0] == "1":
            d.do("serve %d 1" % listener)
    good = sum(c.result() for c in clients)
    ok("4 at once with room for 1: all are served in the end", good == 4, good)

    listener, port = d.listener(2)
    s = d.peer()
    s.connect((d.ip, port))
    d.close(listener)
    try:
        ended = s.recv(1) == b""
    except ConnectionResetError:
        ended = True
    ok("close() of the listener ends who waits", ended)


class Echo:
    """Sends datagrams and compares what comes back. A reply that comes after the limit is late, not wrong, and must not
    be taken for the reply to the next one"""

    def __init__(e, s, address, limit):
        e.s, e.address, e.limit = s, address, limit
        e.good = e.wrong = e.late = e.again = 0
        e.missing, e.answers = [], set()

    def came(e, data):
        before = e.good
        e.ask(data)
        return e.good > before

    def ask(e, data):
        e.s.sendto(data, e.address)
        end = time.monotonic() + e.limit
        while (left := end - time.monotonic()) > 0:
            e.s.settimeout(left)
            try:
                reply, address = e.s.recvfrom(2000)
            except TimeoutError:
                break
            if address == e.address and reply == data:
                e.good += 1
                e.answers.add(reply)
                return
            if address == e.address and reply in e.missing:
                e.missing.remove(reply)
                e.late += 1
            elif address == e.address and reply in e.answers:
                e.again += 1
            else:
                e.wrong += 1
        e.missing.append(data)

    def result(e):
        return "%d good, %d wrong, %d late, %d twice, %d lost" % (e.good, e.wrong, e.late, e.again, len(e.missing))


@case
def udp_echo(d):
    """Datagrams of each size there and back"""
    fd, port = d.bound("udp")
    rounds = 50
    for size in (0, 1, 2, 100, 1471, 1472):
        d.echo(fd, rounds, 1500, 90)
        e = Echo(d.udp_peer(), (d.ip, port), 1)  # its own, for what comes after the last round
        for i in range(rounds):
            e.ask(pattern(i, size))
        d.good()
        ok("%d bytes" % size, rounds - e.good <= d.may_miss(rounds, 1) and not e.wrong, e.result())


@case
def udp_ring(d):
    """So many datagrams that one starts just before the end of each ring of the chip"""
    fd, port = d.bound("udp")
    s = d.udp_peer()
    s.settimeout(0.5)
    rounds, good, silent = 1600, 0, 0  # 12 bytes each in the rings of 4096 and 8192 bytes
    d.echo(fd, rounds, 3000, 60)
    for first in range(0, rounds, 4):
        want = {pattern(i, 4) for i in range(first, first + 4)}
        for data in want:
            s.sendto(data, (d.ip, port))
        with contextlib.suppress(TimeoutError):
            while want:
                want.discard(s.recv(2000))
        good += 4 - len(want)
        silent = silent + 1 if len(want) == 4 else 0  # a pause of the radio ends by itself, a stuck ring does not
        if silent == 4:
            break
    d.good()
    ok("the ring goes on", silent < 4)
    ok("returned and right", rounds - good <= d.may_miss(rounds, rounds * 0.02), good, "of", rounds)


@case
def udp_sizes(d):
    """Every size, on a socket whose place in the chip had a TCP connection before"""
    fd, s = d.outgoing()
    d.start("push %d 5003 1 1000" % fd)  # an odd number of bytes: the datagrams start anywhere in the ring
    got = read(s, 5003)
    d.good()
    same("TCP before", got, pattern(1, 5003))
    s.close()
    d.close(fd)
    time.sleep(0.5)
    udp, port = d.bound("udp")
    ok("the same place", udp == fd, udp)
    sizes, e = range(1473), Echo(d.udp_peer(), (d.ip, port), 0.5)
    d.echo(udp, 2 * len(sizes), 3000, 90)
    for size in sizes:
        e.ask(pattern(size, size))
        if size > 50 and not e.good:
            break
    good, result, again = e.good, e.result(), list(e.missing)
    if good:  # the air takes some by chance, but never all tries of the same size
        for _ in range(0 if d.udp_trouble else 3):
            again = [data for data in again if not e.came(data)]
    d.good()
    ok("0 to 1472 bytes", len(sizes) - good <= d.may_miss(len(sizes), len(sizes) * 0.02) and not e.wrong, result)
    if not d.udp_trouble:
        ok("no size is always lost", not again, *(len(data) for data in again))


@case
def udp_address(d):
    """Addresses, truncation, peek"""
    fd, s = d.open("udp"), d.udp_peer()
    d.do("sendto %d %s %d 300 1" % (fd, *s.getsockname()))
    data, address = s.recvfrom(2000)
    me = d.do("sockname %d" % fd).words
    ok("sendto() without bind()", data == pattern(1, 300) and address == (d.ip, int(me[1])), *address)
    for i, size in enumerate((100, 200, 0, 50)):
        s.sendto(pattern(i, size), address)
    time.sleep(0.3)
    sender = [s.getsockname()[0], str(s.getsockname()[1])]
    for what, command, i, size in (("peek", "100 p", 0, 100), ("truncated", "10", 0, 10), ("the next one is whole", "2000", 1, 200),
                                   ("an empty one", "2000", 2, 0), ("after it", "2000", 3, 50)):
        r = d.do("recvfrom %d %s" % (fd, command))
        ok(what, r.words == [str(size), crc(pattern(i, size))] + sender, *r.words)


@case
def udp_connected(d):
    """connect() of a datagram socket"""
    fd, s, stranger = d.open("udp"), d.udp_peer(), d.udp_peer()
    d.do("connect %d %s %d" % (fd, *s.getsockname()))
    other = d.do("peername %d" % fd).words
    ok("getpeername", (other[0], int(other[1])) == s.getsockname(), *other)
    d.do("send %d 700 1" % fd)
    data, address = s.recvfrom(2000)
    ok("send()", data == pattern(1, 700))
    stranger.sendto(pattern(2, 60), address)
    time.sleep(0.2)
    s.sendto(pattern(3, 70), address)
    d.do("timeout %d r 3000" % fd)
    r = d.do("recv %d 2000" % fd)
    ok("only the peer is heard", r.words == ["70", crc(pattern(3, 70))], *r.words)
    d.fails("recv %d 2000 d" % fd, "EAGAIN")


@case
def udp_burst(d):
    """More datagrams than fit: the rest is lost, none is damaged"""
    fd, port = d.bound("udp")
    s = d.udp_peer()
    sent = {crc(pattern(i, 1000)): i for i in range(300)}
    for i in range(300):
        s.sendto(pattern(i, 1000), (d.ip, port))
        time.sleep(0.0005)
    time.sleep(0.5)
    got = []
    while (r := d.call("recvfrom %d 2000 d" % fd)).ok:
        got.append(sent.get(r.words[1], -1) if r.words[0] == "1000" else -1)
    ok("whole and in order", got and -1 not in got and got == sorted(set(got)), "%d of 300 kept" % len(got))
    s.sendto(pattern(5, 333), (d.ip, port))
    d.do("timeout %d r 3000" % fd)
    ok("and it goes on", d.do("recvfrom %d 2000" % fd).words[:2] == ["333", crc(pattern(5, 333))])


def events(r):
    """The number in the answer to poll, and {fd: revents}"""
    return int(r.words[0]), dict(map(int, w.split(":")) for w in r.words[1:])


@case
def poll(d):
    """poll() with many sockets"""
    listener, port = d.listener()
    udp, udp_port = d.bound("udp")
    (a, pc_a), (b, pc_b), (c, pc_c) = (d.outgoing() for _ in range(3))
    everything = " ".join("%d:%d" % (fd, POLLIN) for fd in (listener, udp, a, b, c))

    def check(name, command, want):
        r = d.do("poll " + command)
        n, seen = events(r)
        ok(name, n == len(want) and all(seen[fd] & want[fd] if fd in want else not seen[fd] for fd in seen), *r.words)
        return r
    r = check("nothing for 300 ms", "300 " + everything, {})
    ok("the time is right", 290e3 <= r.us <= 400e3, r.us, "us")
    r = check("no wait", "0 " + everything, {})
    ok("the time is right", r.us <= 50e3, r.us, "us")
    r = d.do("poll 200")
    ok("no sockets, only the wait", 190e3 <= r.us <= 300e3, r.us, "us")
    check("POLLOUT", "0 %d:4 %d:4 %d:4 %d:4" % (udp, a, b, c), dict.fromkeys((udp, a, b, c), POLLOUT))
    check("negative numbers are left out", "0 -1:1 %d:4" % a, {a: POLLOUT})
    check("POLLNVAL", "0 99:1", {99: POLLNVAL})

    pc_b.sendall(b"x")
    check("a connection", "2000 " + everything, {b: POLLIN})
    d.peer(socket.SOCK_DGRAM).sendto(b"", (d.ip, udp_port))
    d.peer().connect((d.ip, port))
    time.sleep(0.3)
    check("and an empty datagram and a new connection", "2000 " + everything, dict.fromkeys((b, udp, listener), POLLIN))
    d.do("recv %d 10" % b)
    d.do("recvfrom %d 10" % udp)
    d.accept(listener)
    check("all taken", "0 " + everything, {})
    pc_c.close()
    check("the end of a connection", "2000 " + everything, {c: POLLIN})
    ok("then recv() = 0", d.do("recv %d 10" % c).words[0] == "0")

    d.start("poll 10000 %d:1" % a)
    time.sleep(0.4)
    pc_a.sendall(b"x")
    r = d.good()
    ok("woken by data", r.words[0] == "1" and 300e3 < r.us < 800e3, r.us, "us")
    d.start("poll -1 %d:1" % b)
    time.sleep(1)
    pc_b.sendall(b"x")
    r = d.good()
    ok("no limit", r.words[0] == "1" and r.us > 900e3, r.us, "us")


@case(board=True)
def on_ready(d):
    """A call when something is ready, cyw_net_on_ready()"""
    fd, s = d.outgoing()
    r = d.call("on_ready %d 1 300" % fd)
    if r.words == ["EOPNOTSUPP"]:
        return note("not in this build")
    ok("nothing for 300 ms", r.words[0] == "0", *r.words)
    late = []
    for i in range(300):
        d.start("on_ready %d 1 2000" % fd)
        time.sleep(0.002 * (i % 7))  # before, while and after the program asks
        s.sendall(b"x")
        late += [i] * (d.good().words[0] != "1")
        d.do("recv %d 1" % fd)
    ok("a call for each of 300", not late, "missing:", late)


@case
def wake(d):
    """A call that waits ends when something comes, at whatever moment. A wake-up that got lost would take a second"""
    fd, s = d.outgoing()
    slow = []
    for i in range(200):
        d.start("poll 5000 %d:1" % fd)
        time.sleep(0.0015 * (i % 9))  # before, while and after the program begins to wait
        s.sendall(b"x")
        r = d.good()
        if r.words[0] != "1" or r.us > 500e3:
            slow.append((i, r.us))
        d.do("recv %d 1" % fd)
    ok("200 waits ended in time", not slow, "late, us:", slow)


def activity(d, name, seconds, work):
    """What the Pico did during work(): the share of time asleep, and wake-ups and bus transfers in a second. seconds: what it
    has to take, 0 = any time"""
    before = d.values("activity")
    work()
    after = d.values("activity")
    us, asleep, wakes, transfers = ((int(after[k]) - int(before[k])) % (1 << 32) for k in ("us", "asleep", "wakes", "transfers"))
    ok(name, not seconds or seconds * 1e6 <= us <= (seconds + 0.5) * 1e6, "%.1f %% asleep, %.0f wake-ups/s, %.0f transfers/s in %.2f s"
       % (100 * asleep / us, wakes * 1e6 / us, transfers * 1e6 / us, us / 1e6))


@case(board=True)
def idle_clocks(d):
    """Pico W only: the waits and a transfer work with cyw_idle_clocks(), which takes the clock from unused parts of the
    RP2040 while it sleeps"""
    if d.kind != "pico_w":
        return note("not on the board " + d.kind)
    d.do("idle_clocks 0 0")
    try:
        wake(d)
        idle(d)
        on_ready(d)
        latency(d)
    finally:
        d.do("idle_clocks 0xffffffff 0xffffffff")


@case(board=True)
def idle(d):
    """How much the Pico sleeps while it waits, and how often it wakes"""
    d.do("leave")
    activity(d, "joining", 0, d.join)
    listener, _ = d.listener()
    fd, s = d.outgoing()
    d.do("timeout %d r 2000" % fd)
    d.do("timeout %d r 2000" % listener)
    activity(d, "between two commands", 2, lambda: time.sleep(2))
    activity(d, "poll() of a listener and a connection", 2, lambda: d.do("poll 2000 %d:1 %d:1" % (listener, fd)))
    activity(d, "recv() with a time limit", 2, lambda: d.fails("recv %d 10" % fd, "EAGAIN"))
    activity(d, "accept() with a time limit", 2, lambda: d.fails("accept %d" % listener, "EAGAIN"))
    d.close(fd)
    activity(d, "1 MB from the device and 1 MB to it", 0, lambda: one_way(d, (8192,)))


@case
def nonblocking(d):
    """Calls that must not wait"""
    listener, _ = d.listener()
    d.do("nonblock %d 1" % listener)
    d.fails("accept %d" % listener, "EAGAIN")
    fd, s = d.incoming()
    d.fails("recv %d 10 d" % fd, "EAGAIN")
    d.do("nonblock %d 1" % fd)
    r = d.fails("recv %d 10" % fd, "EAGAIN")
    ok("at once", r.us < 50e3, r.us, "us")
    d.do("nonblock %d 0" % fd)
    d.start("recv %d 10" % fd)
    time.sleep(0.5)
    s.sendall(b"x")
    r = d.good()
    ok("waits again after nonblock 0", r.us > 400e3, r.us, "us")

    server, fd = d.server(), d.open()
    d.do("nonblock %d 1" % fd)
    r = d.fails("connect %d %s %d" % (fd, *server.getsockname()), "EINPROGRESS")
    ok("at once", r.us < 50e3, r.us, "us")
    r = d.do("poll 5000 %d:4" % fd)
    ok("POLLOUT when connected", events(r) == (1, {fd: POLLOUT}), *r.words)
    ok("SO_ERROR is 0", d.do("error %d" % fd).words == ["0"])
    s = d.taken(server)
    d.do("send %d 100 1" % fd)
    same("and it works", read(s, 100), pattern(1, 100))

    nobody, fd = d.udp_peer(), d.open()
    d.do("nonblock %d 1" % fd)
    d.fails("connect %d %s %d" % (fd, *nobody.getsockname()), "EINPROGRESS", "ECONNREFUSED")
    n, seen = events(d.do("poll 5000 %d:4" % fd))
    ok("poll() reports a refused one", n == 1 and seen[fd] & (POLLERR | POLLHUP), seen[fd])
    r = d.do("error %d" % fd)
    ok("SO_ERROR is ECONNREFUSED", r.words == ["ECONNREFUSED"], *r.words)
    r = d.do("error %d" % fd)
    ok("and then 0", r.words == ["0"], *r.words)


def small_window(d):
    """A connection to a server with little room on the PC"""
    server = d.server()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
    return d.connect(server)


@case
def full_ring(d):
    """The PC does not read until the device cannot send any more"""
    fd, s = small_window(d)
    want, seed, quiet = b"", 0, 0
    while quiet < 2:  # full when nothing fits for a second: acknowledgements can be late
        n = int(d.do("fill %d %d 1000" % (fd, seed)).words[0]) or int(d.do("fill %d %d 1" % (fd, seed)).words[0])
        want, seed, quiet = want + pattern(seed, n), seed + 1, 0 if n else quiet + 1
        time.sleep(1)
    r = d.do("poll 300 %d:4" % fd)
    ok("no POLLOUT when full", r.words[0] == "0", len(want), "bytes", *r.words)
    d.fails("send %d 10 1 d" % fd, "EAGAIN")
    d.do("timeout %d w 300" % fd)
    r = d.fails("send %d 10 1" % fd, "EAGAIN")
    ok("SO_SNDTIMEO is right", 290e3 <= r.us <= 500e3, r.us, "us")
    got = go(read, s, len(want))
    r = d.do("poll 5000 %d:4" % fd)
    ok("POLLOUT when the PC reads", events(r) == (1, {fd: POLLOUT}), *r.words)
    same("nothing is lost", got.result(), want)


@case
def timeouts(d):
    """SO_RCVTIMEO"""
    fd, s = d.incoming()
    udp, _ = d.bound("udp")
    for name, f, command in (("TCP", fd, "recv"), ("UDP", udp, "recvfrom")):
        for ms in (100, 1500):
            d.do("timeout %d r %d" % (f, ms))
            r = d.fails("%s %d 10" % (command, f), "EAGAIN")
            ok("%s %d ms" % (name, ms), ms * 990 <= r.us <= ms * 1000 + 150e3, r.us, "us")
    d.do("timeout %d r 0" % fd)
    d.start("recv %d 10" % fd)
    time.sleep(2)
    s.sendall(b"x")
    r = d.good()
    ok("0 = no limit", r.us > 1.9e6, r.us, "us")


@case
def peek(d):
    """MSG_PEEK"""
    fd, s = d.incoming()
    s.sendall(pattern(1, 3000))
    time.sleep(0.3)
    for what, command, size in (("a part", "10 p", 10), ("all", "4000 p", 3000), ("all again", "4000 p", 3000), ("taken", "4000", 3000)):
        r = d.do("recv %d %s" % (fd, command))
        ok(what, r.words == [str(size), crc(pattern(1, size))], *r.words)
    d.fails("recv %d 10 pd" % fd, "EAGAIN")


@case
def slow_receiver(d):
    """The window closes and nothing is lost"""
    fd, s = d.incoming()
    size = 300000
    sent = go(s.sendall, pattern(1, size))
    time.sleep(8)
    r = d.do("pull %d %d 1 1000 2" % (fd, size), 90)
    sent.result()
    ok("the device reads nothing for 8 s, then slowly", True, "%.1f s" % (r.us / 1e6))

    fd, s = small_window(d)
    d.start("push %d %d 2 4096" % (fd, size), 90)
    time.sleep(8)
    got = read(s, size, 1000, 0.002)
    d.good()
    same("the PC reads nothing for 8 s, then slowly", got, pattern(2, size))


@case
def names(d):
    """Names that exist and that do not"""
    r = d.do("resolve 192.0.2.1")
    ok("a number", r.words == ["192.0.2.1"], *r.words)
    if d.native:
        r = d.do("resolve localhost")
        ok("localhost", r.words == ["127.0.0.1"], *r.words)
    else:
        r = d.do("resolve " + d.name)
        ok(d.name, True, *r.words, "%.1f ms" % (r.us / 1000))
        d.fails("resolve nope.invalid", "ENOENT")
        d.fails("resolve nobody-has-this-name.local", "ENOENT")  # asked from everybody, and nobody answers
    d.fails("resolve %s.test" % ("x" * 64), "ENOENT", "EINVAL")  # a part of a name has 63 letters at most


def unused(d, before):
    """All sockets are free again, perhaps only after a while"""
    end = time.time() + 25
    while (now := d.room()[0]) < before and time.time() < end:
        time.sleep(0.5)
    ok("all sockets are back", now >= before, now, "of", before)  # one of the case before may have been closing then


def memory(d, before=None):
    now = {k: int(v) for k, v in d.values("memory").items()}
    r = d.call("pool")
    now |= {"pool_" + k: int(v) for k, v in (w.split("=") for w in r.words)} if r.ok else {}
    if before:
        if r.ok:
            ok("all blocks are back", now["pool_free"] >= before["pool_free"] - 2, r.words)  # a frame may be there now
        lost = now["files"] - before["files"] if d.native else before["chip"] - now["chip"]
        ok("no memory is lost", lost <= (0 if d.native else 4000), lost, *("%s=%d" % i for i in now.items()))
        if not d.native:
            ok("nor on the Pico", now["pico_heap_used"] <= before["pico_heap_used"], now["pico_heap_used"])
            ok("no failed check in lwIP", not now["lwip_assert"])
    return now


@case
def cycles(d):
    """200 connections after each other"""
    room, count = d.room()[0], 200
    server, (listener, port) = d.server(), d.listener()

    def serve():
        for _ in range(count):
            s, _ = server.accept()
            with s:
                s.settimeout(30)
                byte = s.recv(1)
                s.sendall(byte)
                if not byte[0] & 1:
                    s.recv(1)  # the device ends first

    def clients():
        for i in range(count):
            with socket.create_connection((d.ip, port), 30) as s:
                s.sendall(pattern(i, 100))
                if read(s, 100) != pattern(i, 100):
                    raise Failed("connection %d" % i)

    def once():
        served = go(serve)
        out = d.do("cycles %s %d %d" % (*server.getsockname(), count), 120)
        served.result()
        served = go(clients)
        into = d.do("serve %d %d" % (listener, count), 120)
        served.result()
        ok("%d out and %d in" % (count, count), into.words[1] == "errors=0",
           "%.1f ms and %.1f ms each" % (out.us / count / 1000, into.us / count / 1000), *into.words)
    once()  # fills what stays allocated
    before = memory(d)
    once()
    memory(d, before)
    for _ in range(count):
        d.do("close %s" % d.do("socket tcp").words[0])
    ok("%d without a connection" % count, True)
    d.close(listener)
    unused(d, room)
    memory(d, before)


def soak(d, seconds):
    """Random work for some time"""
    seed = random.getrandbits(32)
    r = random.Random(seed)
    note("random seed %d" % seed)
    room, before = d.room()[0], memory(d)
    end, rounds, moved, told = time.time() + seconds, 0, 0, time.time()
    while time.time() < end:
        fd, s = r.choice((d.outgoing, d.incoming))()
        for _ in range(r.randrange(1, 4)):
            size, chunk, data = r.randrange(1, 300000), r.randrange(1, BLOCK), r.randrange(1 << 30)
            what = r.choice(("push", "pull", "duplex"))
            sent = go(s.sendall, pattern(data, size)) if what != "push" else None
            d.start("%s %d %d %d %d" % (what, fd, size, data, chunk), 120)
            if what != "pull" and read(s, size) != pattern(data, size):
                raise Failed("%s: %d bytes, seed %d, %d a call" % (what, size, data, chunk))
            d.good()
            if sent:
                sent.result()
            moved += size
        if r.random() < 0.3:
            reset(s)
        d.clean()
        rounds += 1
        if time.time() - told > 60:
            told = time.time()
            note("%d connections, %.1f MB, %s" % (rounds, moved / MB, memory(d)))
    ok("%d s" % seconds, rounds > 0, "%d connections, %.1f MB" % (rounds, moved / MB))
    unused(d, room)
    memory(d, before)


@contextlib.contextmanager
def losses(d, percent):
    """The chip drops frames in both directions"""
    d.do("loss %d" % round(percent * 2.56))
    try:
        yield
    finally:
        if not d.command:
            d.do("loss 0")


def small_transfers(d, percent):
    with losses(d, percent):
        tcp_client(d)
        tcp_server(d)
        half_close(d)
        d.clean()
        fd, port = d.bound("udp")
        s = d.udp_peer()
        s.settimeout(0.5)
        d.start("udp_echo %d 200 2000" % fd, 150)
        good = 0
        for i in range(200):
            s.sendto(pattern(i, 500), (d.ip, port))
            with contextlib.suppress(TimeoutError):
                good += s.recv(2000) == pattern(i, 500)
        d.good()
        # Each datagram passes the chip twice. This also shows that frames are really dropped
        ok("UDP loses about %d %%" % (2 * percent), 200 * (1 - 5 * percent / 100) <= good < 200, good, "of 200")


@case(board=True)
def loss1(d):
    """All transfers with 1 % of the frames lost in each direction, 2 minutes"""
    small_transfers(d, 1)
    with losses(d, 1):
        one_way(d, CHUNKS, 300)
        both_ways(d, 300)


@case(board=True)
def loss5(d):
    """Small transfers with 5 % of the frames lost in each direction"""
    small_transfers(d, 5)
    d.clean()
    with losses(d, 5):
        crowd(d)


@case(board=True)
def loss5_one_way(d):
    """512 KB each way with 5 % lost, 3 minutes"""
    with losses(d, 5):
        one_way(d, CHUNKS, 300, MB // 2)


@case(board=True)
def loss5_both_ways(d):
    """1 MB each way at once with 5 % lost"""
    with losses(d, 5):
        both_ways(d, 300)


@case(board=True)
def sizes_to_all(d):
    """From the PC to everybody, each size around 512 bytes on air: there the chip changes from one way to receive to another"""
    info = d.values("info")
    everybody = str(ipaddress.ip_network("%(ip)s/%(mask)s" % info, strict=False).broadcast_address)
    fd, port = d.bound("udp")
    s, never = d.udp_peer(), []
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    for size in range(400, 436):  # the headers and the proof have 80 or 84 bytes, and the chip adds 8
        for _ in range(8):  # nobody sends a broadcast again
            d.start("udp_echo %d 1 400" % fd)
            s.sendto(pattern(size, size), (everybody, port))
            if d.good().words == ["1"]:
                break
        else:
            never.append(size)
    ok("each size comes", not never, *never)


@case(board=True)
def broadcast(d):
    """Datagrams to everyone"""
    s = d.peer(socket.SOCK_DGRAM)
    s.bind(("", 0))
    fd, port = d.open("udp"), s.getsockname()[1]
    d.fails("sendto %d 255.255.255.255 %d 50 1" % (fd, port), "EACCES")
    d.do("option %d broadcast 1" % fd)
    sent, good = 20, set()
    for seed in range(1, sent + 1):
        time.sleep(0.1)  # nobody sends a broadcast again, and who misses one often misses all of the same moment
        d.do("sendto %d 255.255.255.255 %d 50 %d" % (fd, port, seed))
    s.settimeout(3)
    with contextlib.suppress(TimeoutError):
        while len(good) < sent:
            data, address = s.recvfrom(2000)
            good |= {seed for seed in range(1, sent + 1) if data == pattern(seed, 50) and address[0] == d.ip}
    ok("most arrive", len(good) > sent // 2, "%d of %d" % (len(good), sent))


ANSWERS = {"one.test": ["192.0.2.1"], "two.test": ["192.0.2.2", "192.0.2.3"], "alias.test": ["one.test", "192.0.2.1"],
           "late.test": ["192.0.2.4"], "empty.test": []}


def dns_name(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"


def dns_answer(query, asked):
    """Answer to a DNS query from ANSWERS, or None for silence. asked counts the queries for each name"""
    at, parts = 12, []
    while query[at]:
        parts.append(query[at + 1:at + 1 + query[at]].decode())
        at += 1 + query[at]
    name = ".".join(parts).lower()
    asked[name] += 1
    if name == "silent.test" or name == "late.test" and asked[name] == 1:
        return None
    records, owner = b"", b"\xc0\x0c"  # the name in the question
    values = ANSWERS.get(name, [])
    for value in values:
        alias = value in ANSWERS
        data = dns_name(value) if alias else socket.inet_aton(value)
        records += owner + struct.pack(">HHIH", 5 if alias else 1, 1, 60, len(data)) + data
        owner = dns_name(value) if alias else owner
    flags = 0x8180 if name in ANSWERS else 0x8183  # 3 = no such name
    return query[:2] + struct.pack(">HHHHH", flags, 1, len(values), 0, 0) + query[12:at + 5] + records


def dns_serve(s, asked):
    with contextlib.suppress(OSError):  # until the socket is closed
        while True:
            query, address = s.recvfrom(2000)
            if answer := dns_answer(query, asked):
                s.sendto(answer, address)


@contextlib.contextmanager
def dns_server(d, server):
    """The device keeps its address, but as a fixed one, and asks this server"""
    i = d.values("info")
    d.do("leave")
    d.do("static %s %s %s %s" % (i["ip"], i["mask"], i["gateway"], server))
    try:
        d.join()
        now = d.values("info")
        ok("fixed address", (now["ip"], now["dns"]) == (i["ip"], server))
        yield
    finally:
        if not d.command:
            d.do("leave")
            d.do("static 0.0.0.0 0.0.0.0 0.0.0.0 0.0.0.0")
            d.join()
            d.ip = d.values("info")["ip"]


def clock_of(d, answers=0, limit=15):
    """The time of the board once it has had more than so many answers of servers, how far that is from the PC's, and its count"""
    end = time.time() + limit
    while True:
        before = time.time()
        v = {k: int(x) for k, x in d.values("clock").items()}
        pc = (before + time.time()) / 2
        if v["known"] and v["answers"] > answers:
            return v, v["seconds"] + v["ns"] / 1e9 - pc
        if time.time() > end:
            raise Failed("no answer of a time server: %s" % v)
        time.sleep(0.2)


@case(board=True)
def icmp(d):
    """Pings of our own, with the time that the chip measures: the router, this PC, nobody. Needs a program with CYW_NET_TIGHT"""
    info = d.values("info")
    for name, address in ("the router", info["gateway"]), ("this PC", d.pc):
        times, whole = [], []
        for _ in range(20):
            r = d.call("icmp %s 1000" % address)
            if r.ok:
                times.append(int(r.words[0].split("=")[1]) / 1000)
                whole.append(r.us / 1000)
        ok("%s answers 20 of 20" % name, len(times) == 20, len(times))
        if times:
            note("ms: %.2f lowest, %.2f median, %.2f highest. The whole call: %.1f median"
                 % (min(times), statistics.median(times), max(times), statistics.median(whole)))
    net = ipaddress.ip_network("%s/%s" % (info["ip"], info["mask"]), strict=False)
    for nobody in reversed(list(net.hosts())):  # the highest address that does not answer this PC
        if str(nobody) not in (info["ip"], info["gateway"], d.pc) and (d.ip.startswith("192.0.2.") or subprocess.run(
                ["ping", "-c", "1", "-t", "1", str(nobody)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode):
            break
    r = d.fails("icmp %s 300" % nobody, "ETIMEDOUT")
    ok("after its limit", 0.3e6 <= r.us < 0.6e6, "%.0f ms" % (r.us / 1000))
    r = d.fails("icmp %s 20000" % nobody, "EHOSTUNREACH")
    ok("nobody has the address: known after 4 questions", 3e6 < r.us < 8e6, "%.1f s" % (r.us / 1e6))
    ok("the router still answers", d.call("icmp %s 1000" % info["gateway"]).ok)


@case(board=True)
def clock(d):
    """The time of day for programs, and which server the chip asks. Needs a program with CYW_NET_TIGHT"""
    virtual = d.ip.startswith("192.0.2.")
    slack = 0.3 if virtual else 0.05  # the clock of this PC, and the way of the command. A virtual board runs in steps

    def asks(name, server, first_of_network, ahead=0):
        before = clock_of(d)[0]["answers"]
        d.do("time_server %s %d" % (server, first_of_network))
        v, off = clock_of(d, before)
        ok(name, abs(off - ahead) <= v["wrong_ms"] / 1000 + slack, "%+.0f ms, wrong by %d at most" % ((off - ahead) * 1000, v["wrong_ms"]))

    v, off = clock_of(d)
    ok("the time of day", abs(off) <= v["wrong_ms"] / 1000 + slack, "%+.0f ms from the PC, wrong by %d at most" % (off * 1000, v["wrong_ms"]))
    first, more = v["wrong_ms"], 0
    while v["wrong_ms"] > 100 and more < 3:  # after an answer that was too long on its way the chip asks again after 2, 4 and 8 s
        v, more = clock_of(d, v["answers"], 10)[0], more + 1
    ok("it is as good as promised", v["wrong_ms"] <= 100, "%d ms, the first answer %d, %d more waited for" % (v["wrong_ms"], first, more))
    if virtual:  # its network has a server that is 1000 s ahead, and DHCP names that one
        asks("a server by its name", "ahead.test", 0, 1000)
        asks("the one of the build again", "-", 0)
        asks("a server by its address", "192.0.2.3", 0, 1000)
        asks("the one of the build, but first the one that the network names", "-", 1, 1000)
        asks("and without it", "-", 0)
    else:
        asks("a server by its name", "time.cloudflare.com", 0)
        asks("a server by its address", socket.gethostbyname("time.apple.com"), 0)
        asks("the one that the network names, or the one of the build", "-", 1)
        asks("the one of the build", "-", 0)
    d.fails("time_server %s.test 0" % ("x" * 64), "EINVAL")
    before = clock_of(d)[0]["answers"]
    d.do("time_server nobody.invalid 0")
    time.sleep(3)
    v, off = clock_of(d)
    ok("a server that is not there: the clock goes on", v["answers"] == before and abs(off) <= v["wrong_ms"] / 1000 + slack, "%+.0f ms" % (off * 1000))
    d.do("time_server - 0")


@case(board=True)
def dns(d):
    """A DNS server on the PC with unusual answers"""
    s = d.peer(socket.SOCK_DGRAM)
    dns_port.bind(s)
    s.settimeout(None)
    asked = collections.Counter()
    threading.Thread(target=dns_serve, args=(s, asked), daemon=True).start()
    with dns_server(d, d.pc):
        for name in ("one.test", "two.test", "alias.test", "late.test", "ONE.test"):
            r = d.call("resolve " + name)
            ok(name, r.ok and r.words[0] in ANSWERS[name.lower()], *r.words, "%d queries, %.1f s" % (asked[name.lower()], r.us / 1e6))
        for name in ("none.test", "empty.test"):
            d.fails("resolve " + name, "ENOENT")
        d.fails("resolve silent.test", "ETIMEDOUT")


@case(board=True)
def dns_silent(d):
    """The DNS server is an address of the local network that nobody has"""
    i = d.values("info")
    network = ipaddress.ip_network("%s/%s" % (i["ip"], i["mask"]), strict=False)
    for address in list(network.hosts())[-2:-50:-1]:
        # Without an answer the system knows no hardware address for it either
        subprocess.run(["ping", "-c", "1", "-t", "1", str(address)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if "no entry" in (known := subprocess.run(["arp", "-n", str(address)], capture_output=True, text=True)).stdout + known.stderr or "incomplete" in known.stdout:
            break
    else:
        raise Failed("no unused address found")
    with dns_server(d, str(address)):
        d.fails("resolve silent.test", "ETIMEDOUT")
        d.fails("resolve nobody-has-this-name.local", "ENOENT")


@case(board=True)
def leaves(d):
    """Leaving while frames wait to be sent: with a virtual board one that goes out without a key ends the board"""
    for i in range(8):
        fd, _ = d.connect(d.server())
        d.do("push %d 20000 %d 20000" % (fd, i))  # returns with much still to send
        d.do("leave")
        d.join()
        d.clean()
    tcp_client(d)


@case(board=True)
def joins(d):
    """Joining fails with the right errno, and works again"""
    d.do("leave")
    ok("left", d.values("info")["up"] == "0")
    def fails(name, password, reason):
        d.start("join", 100, credentials(d.wifi, name, password))
        r = d.finish()
        ok("join: " + reason, not r.ok and r.words[0] == reason, *r.words, "%.1f s" % (r.us / 1e6))
    fails(b"no network has this name 7f3a", None, "ENOENT")
    fails(None, b"not the password", "EACCES")
    d.join()
    d.join()  # once more, while it is joined
    tcp_client(d)
    d.clean()
    # A fixed address is there before the connection, and must not pass for one
    d.ip = d.values("info")["ip"]
    with dns_server(d, d.pc):
        tcp_client(d)
        d.clean()
        d.do("leave")
        fails(None, b"not the password", "EACCES")
        d.join()
        tcp_client(d)
        d.clean()


@case
def watchdog(d):
    """A command over its time limit ends the program, and it comes back"""
    fd, _ = d.incoming()
    try:
        d.call("recv %d 10" % fd, 2)
        ok("the program ends", False)
    except Lost:
        ok("the program ends", True)
        reason = d.recover()
        ok("it is back", reason in ("native", "watchdog"), reason)


# ---- Run --------------------------------------------------------------------------------------------------------

def run(d, name, f):
    print("--", name, flush=True)
    t = time.time()
    try:
        f(d)
        d.clean()
    except Lost as e:
        ok(name, False, e)
        note("it is back, reset: " + d.recover())
    except (Failed, OSError, threading.BrokenBarrierError) as e:
        ok(name, False, type(e).__name__, e)
        try:
            if d.command:  # it still works on it: now the sockets of the PC close, or the time limit ends it
                for s in d.peers:
                    s.close()
                d.finish()
            d.tell()
            d.clean()
        except Lost as e:
            note("it is back, reset: " + d.recover())
    d.check()
    note("%.1f s" % (time.time() - t))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("arguments", nargs="*", metavar="PORT case", help="without cases: all")
    p.add_argument("--native", action="store_true", help="test the sockets of this PC, without a port")
    p.add_argument("--list", action="store_true", help="show the cases")
    p.add_argument("--wifi", metavar="FILE", help="in place of ~/.cyw43-test-wifi. With --native only tests the way of it")
    p.add_argument("--second", metavar="PORT", help="another board with tests/net, for the case that needs a second computer")
    p.add_argument("--name", default="example.com", help="name for the case names, default %(default)s")
    p.add_argument("--idle", nargs="?", const="plain", choices=("plain", "clocks"),
                   help="only start and join. The board then waits for commands, to measure its power. clocks: with cyw_idle_clocks(0, 0)")
    p.add_argument("--udp-trouble", type=float, default=0, metavar="PERCENT", help="of the datagrams that the network loses or doubles in "
                   "each direction on purpose, as tests/virtual/air.py can")
    p.add_argument("--soak", type=int, metavar="SECONDS", help="random transfers after the cases; alone if none are given")
    a = p.parse_args()
    if a.list:
        for name, f in cases.items():
            print("%-16s%s%s" % (name, f.__doc__, " (board only)" if f.board else ""))
        return
    if not a.native and not a.arguments:
        p.error("PORT or --native")
    wanted = a.arguments if a.native else a.arguments[1:]
    if unknown := set(wanted) - set(cases):
        p.error("unknown cases: " + " ".join(sorted(unknown)))
    d = Native(a.wifi) if a.native else Board(a.arguments[0], a.wifi or "~/.cyw43-test-wifi")
    d.name, d.udp_trouble = a.name, a.udp_trouble
    if a.second:
        d.second = Board(a.second, a.wifi or "~/.cyw43-test-wifi")
    for name in wanted or (() if a.soak or a.idle else cases):
        if cases[name].board and d.native:
            print("--", name, "needs the board", flush=True)
        else:
            run(d, name, cases[name])
    if a.soak:
        run(d, "soak", lambda d: soak(d, a.soak))
    if a.idle == "clocks":
        d.do("idle_clocks 0 0")
    d.end()
    print("ALL OK" if not bad else "%d FAILED" % bad)
    sys.exit(bad > 0)


if __name__ == "__main__":
    main()
