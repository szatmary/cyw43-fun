"""TLS for the sockets:  python tests/tls.py PORT [case ...]     with the program tests/tls on the board
The PC is the server and has to be on the same network; its certificates are made for the run, and only the board gets
their root. The name of the network is line 1 of ~/.cyw43-test-wifi, the password line 2; they only go to the board over
USB. The case "web" uses the internet. --list shows the cases; "notime" is only for a program
built with -DCYW_NET_TIME_SERVER=none.test, "two" for one with -DCYW_NET_TLS_CONNECTIONS=2 -DCYW_NET_SOCKETS=2
-DCYW_NET_RX_BYTES=2048 -DCYW_NET_TX_BYTES=2048 and without HTTP and MQTT. Needs pyserial and openssl."""

import contextlib, hashlib, http.server, os, pathlib, socket, ssl, struct, subprocess, sys, tempfile, threading, time, zlib
import serial
import dns_port

MB = 1 << 20
NAME = "board.test"
# errno of the Pico
EPERM, EIO, ENXIO, ENFILE, ESTALE, EPROTO, EBADMSG, EOPNOTSUPP, ECONNRESET, ETIME, ENOSYS = 1, 5, 6, 23, 133, 71, 77, 95, 104, 62, 88
EINVAL, EAGAIN, EPROTONOSUPPORT, ECONNREFUSED, ETIMEDOUT, ENODATA, EMSGSIZE = 22, 11, 123, 111, 116, 61, 122
REFUSED = EPERM, ENXIO, ESTALE, EPROTO, EBADMSG
bad = 0


def ok(name, good, *info):
    global bad
    bad += not good
    print("ok  " if good else "FAIL", name, *info, flush=True)


def pattern(at, n):
    return bytes((i * 7 + (i >> 8) * 13 + (i >> 16)) & 255 for i in range(at, at + n))


BIG = pattern(0, MB)

# ---- Certificates -----------------------------------------------------------------------------------------------


def openssl(*a, data=None):
    r = subprocess.run(["openssl", *map(str, a)], input=data, capture_output=True)
    assert not r.returncode, r.stderr.decode()
    return r.stdout


class Authority:
    def __init__(c, folder, name, kind):
        c.folder, c.name, c.serial = pathlib.Path(folder), name, 0
        c.pem, c.key = c.folder / (name + ".pem"), c.folder / (name + ".key")
        c.make_key(c.key, kind)
        openssl("req", "-x509", "-new", "-key", c.key, "-out", c.pem, "-days", 3650, "-subj", "/CN=Test root " + name,
                "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")

    @staticmethod
    def make_key(path, kind):
        alg, opt = ("RSA", "rsa_keygen_bits:" + kind[3:]) if kind[:3] == "rsa" else ("EC", "ec_paramgen_curve:" + kind)
        openssl("genpkey", "-algorithm", alg, "-pkeyopt", opt, "-out", path)

    def server(c, kind="P-256", name=NAME, start="20250101000000Z", end="20400101000000Z", intermediate=None):
        """A certificate for a server. Returns the files of the chain and of the key"""
        c.serial += 1
        at = c.folder / ("%s%d" % (c.name, c.serial))
        key, chain, ext = at.with_suffix(".key"), at.with_suffix(".pem"), at.with_suffix(".ext")
        c.make_key(key, kind)
        ca_pem, ca_key, more = c.pem, c.key, b""
        if intermediate:
            ca_key, ca_pem = at.with_suffix(".ik"), at.with_suffix(".ip")
            c.make_key(ca_key, intermediate)
            ext.write_text("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n")
            request = openssl("req", "-new", "-key", ca_key, "-subj", "/CN=Test intermediate")
            openssl("x509", "-req", "-CA", c.pem, "-CAkey", c.key, "-not_before", "20250101000000Z",
                    "-not_after", "20400101000000Z", "-extfile", ext, "-out", ca_pem,
                    "-sha384", data=request)
            more = ca_pem.read_bytes()
        ext.write_text("subjectAltName=DNS:%s\nbasicConstraints=CA:FALSE\n" % name)
        request = openssl("req", "-new", "-key", key, "-subj", "/CN=server")
        openssl("x509", "-req", "-CA", ca_pem, "-CAkey", ca_key, "-not_before", start, "-not_after", end, "-extfile",
                ext, "-out", chain, data=request)
        chain.write_bytes(chain.read_bytes() + more)
        return chain, key

    def root(c):
        """For the command "root" of the board: hash of the name, and the public key"""
        der = openssl("x509", "-in", c.pem, "-outform", "DER")

        def element(at):
            n, size = der[at + 1], 2
            if n & 128:
                size += n & 127
                n = int.from_bytes(der[at + 2 : at + size], "big")
            return at + size, at + size + n

        at = element(element(0)[0])[0]
        for _ in range(5):  # version, number, algorithm, issuer, dates
            at = element(at)[1]
        name = der[at : element(at)[1]]
        public = openssl("x509", "-in", c.pem, "-pubkey", "-noout")
        key = openssl("pkey", "-pubin", "-outform", "DER", data=public)
        return "%s %s" % (hashlib.sha256(name).hexdigest(), key.hex())


def context(files, ciphers=None, groups=None):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.maximum_version = ssl.TLSVersion.TLSv1_2
    c.load_cert_chain(*files)
    if ciphers:
        c.set_ciphers(ciphers)
    if groups:
        c.set_ecdh_curve(groups)
    return c


# ---- Servers ----------------------------------------------------------------------------------------------------


class Listener:
    """Calls serve(connection, number) in a thread for each connection"""

    def __init__(l, serve, tls=None):
        l.serve, l.tls, l.count, l.resumed, l.seen = serve, tls, 0, 0, []
        l.s = socket.create_server(("", 0), backlog=20)
        l.port = l.s.getsockname()[1]
        threading.Thread(target=l.run, daemon=True).start()

    def run(l):
        while True:
            try:
                c, _ = l.s.accept()
            except OSError:
                return
            l.count += 1
            threading.Thread(target=l.one, args=(c, l.count), daemon=True).start()

    def one(l, c, n):
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            with c:
                if l.tls:
                    with l.tls.wrap_socket(c, server_side=True) as t:
                        l.resumed += t.session_reused
                        l.cipher = t.cipher()[0]
                        l.serve(t, n)
                        l.seen.append("end")
                else:
                    l.serve(c, n)
                    l.seen.append("end")
        except (OSError, EOFError) as e:
            l.seen.append(repr(e))


def commands(c, n):
    """What the board asks for, until it says goodbye"""
    f = c.makefile("rb")
    while line := f.readline():
        what, size = line.decode().split()
        size = int(size)
        if what == "give":
            c.sendall(BIG[:size])
        elif what == "take":
            good = f.read(size) == BIG[:size]
            c.sendall(b"y" if good else b"no")
        elif what == "echo":
            while size:
                data = f.read1(min(size, 16384))
                if not data:
                    raise EOFError
                c.sendall(data)
                size -= len(data)
        elif what == "end":  # with a goodbye
            c.sendall(BIG[:size])
            c.unwrap() if isinstance(c, ssl.SSLSocket) else None
            return
        elif what == "cut":  # without
            c.sendall(BIG[:size])
            s = socket.socket(fileno=os.dup(c.fileno()))
            s.shutdown(socket.SHUT_RDWR)
            return


class Web(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def reply(w, data, length=True):
        w.send_response(200)
        if length:
            w.send_header("Content-Length", str(len(data)))
        else:
            w.close_connection = True
        w.end_headers()
        w.wfile.write(data)

    def do_GET(w):
        if w.path == "/agent":
            return w.reply(w.headers["User-Agent"].encode())
        w.reply(BIG[: int(w.path[1:].split("-")[0])], "-" not in w.path)

    def do_POST(w):
        w.reply(w.rfile.read(int(w.headers["Content-Length"])))

    def log_message(w, *a):
        pass


def whole(data):
    return "%d bytes, CRC %08x" % (len(data), zlib.crc32(data))


def web(c, n):
    Web(c, ("", 0), None)
    if isinstance(c, ssl.SSLSocket):
        with contextlib.suppress(OSError):
            c.unwrap()


def broker(c, n):
    """A small broker, strict about what it gets"""
    f, subscribed, number = c.makefile("rb"), False, 0

    def need(n):
        b = f.read(n)
        if len(b) < n:
            raise EOFError
        return b

    while True:
        kind, size, shift = need(1)[0], 0, 0
        while True:
            b = need(1)[0]
            size |= (b & 127) << shift
            shift += 7
            if b < 128:
                break
        d = need(size)
        if kind >> 4 == 1:
            assert d[:7] == b"\0\4MQTT\4" and d.endswith(b"\0\1u\0\5right")
            c.sendall(b"\x20\2\0\0")
        elif kind >> 4 == 3:
            n = struct.unpack(">H", d[:2])[0]
            topic, rest = d[2 : 2 + n], d[2 + n :]
            if kind & 6:
                c.sendall(b"\x40\2" + rest[:2])
                rest = rest[2:]
            if topic == b"cmd/drop":
                return
            body = d[: 2 + n] + rest
            head = bytes([0x30])
            n = len(body)
            while True:
                head += bytes([n & 127 | (128 if n > 127 else 0)])
                n >>= 7
                if not n:
                    break
            if subscribed:
                c.sendall(head + body)
        elif kind >> 4 == 8:
            subscribed = True
            c.sendall(b"\x90\3" + d[:2] + b"\1")
        elif kind >> 4 == 12:
            c.sendall(b"\xd0\0")
        elif kind >> 4 == 14:
            return


def changing(port, at):
    """In front of a server: changes the byte `at` of what it sends"""

    def serve(c, n):
        s = socket.create_connection(("127.0.0.1", port))

        def up():
            with contextlib.suppress(OSError):
                while d := c.recv(65536):
                    s.sendall(d)
                s.shutdown(socket.SHUT_WR)

        threading.Thread(target=up, daemon=True).start()
        sent = 0
        while d := bytearray(s.recv(65536)):
            if sent <= at < sent + len(d):
                d[at - sent] ^= 1
            sent += len(d)
            c.sendall(d)

    return Listener(serve)


def by_record(port, send):
    """In front of a server: calls send(connection, record, number) for each of its records after the handshake"""

    def serve(c, n):
        s = socket.create_connection(("127.0.0.1", port))

        def up():
            with contextlib.suppress(OSError):
                while d := c.recv(65536):
                    s.sendall(d)

        threading.Thread(target=up, daemon=True).start()
        f, number = s.makefile("rb"), 0
        while len(head := f.read(5)) == 5:
            record = head + f.read(int.from_bytes(head[3:], "big"))
            if head[0] == 23:
                send(c, record, number)
                number += 1
            else:
                c.sendall(record)

    return Listener(serve)


class Dns:
    """Gives the address of this PC for names in .test, and for others what the PC knows"""

    def __init__(d, me):
        d.me, d.clock, d.asked = me, None, []
        d.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        dns_port.bind(d.s)
        threading.Thread(target=d.run, daemon=True).start()

    def run(d):
        while True:
            q, who = d.s.recvfrom(1500)
            at, labels = 12, []
            while q[at]:
                labels.append(q[at + 1 : at + 1 + q[at]].decode())
                at += 1 + q[at]
            name = ".".join(labels)
            d.asked.append(name)
            ip = None
            if name.endswith(".test"):
                ip = d.me
            elif name != "pool.ntp.org" or d.clock:
                with contextlib.suppress(OSError):
                    ip = socket.gethostbyname(name)
            head = q[:2] + (b"\x81\x80" if ip else b"\x81\x83") + b"\0\1" + (b"\0\1" if ip else b"\0\0") + bytes(4)
            answer = b"\xc0\x0c\0\1\0\1\0\0\0\1\0\4" + socket.inet_aton(ip) if ip else b""
            d.s.sendto(head + q[12 : at + 5] + answer, who)


# ---- The board --------------------------------------------------------------------------------------------------


class Board:
    def __init__(b, path):
        b.s = serial.Serial(path, 115200, timeout=0.1)
        b.hidden = []
        time.sleep(0.3)
        b.s.reset_input_buffer()

    def do(b, command, limit=65, show=False):
        b.s.write(command.encode() + b"\n")
        b.text, end = [], time.time() + limit
        line = b""
        while time.time() < end:
            line += b.s.readline()
            if not line.endswith(b"\n"):
                continue
            text, line = line.decode(errors="replace").strip(), b""
            for secret, name in b.hidden:
                text = text.replace(secret, name)
            if text.startswith("= "):
                b.result, b.errno, b.us = map(int, text[2:].split())
                return b.result
            b.text.append(text)
            if show:
                print("    ", text, flush=True)
        sys.exit("no answer to '%s', it said %s" % (command.split("\n")[0].split(" ")[0], b.text))

    def state(b):
        b.do("state")
        w = b.text[-1].split()
        return dict(zip(w[::2], map(int, w[1::2])))


class Test:
    def __init__(t, board):
        t.b = board
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.connect(("192.0.2.1", 9))  # sends nothing
        t.me = u.getsockname()[0]
        name, password = (pathlib.Path.home() / ".cyw43-test-wifi").read_text().split("\n")[:2]
        board.hidden = [(password, "***"), (name, "<network>"), (t.me, "<PC>")]
        r = board.do("join\n%s\n%s" % (name, password), 50)
        joined = [l for l in board.text if l.startswith("ip ")]
        ok("joined", r == 0, board.errno, *([joined[0].split(", ")[1]] if joined else board.text))
        if r:
            sys.exit(1)
        t.folder = tempfile.TemporaryDirectory()
        t.ca = Authority(t.folder.name, "a", "P-256")
        t.files = t.ca.server()
        t.server = Listener(commands, context(t.files))
        t.plain = Listener(commands)
        t.dns = Dns(t.me)
        board.do("dns " + t.me)
        board.do("root " + t.ca.root())
        if "notime" not in sys.argv:
            board.do("time %d" % time.time())

    def open(t, server=None, name=NAME):
        return t.b.do("open %s %s %d" % (name, t.me, (server or t.server).port))

    def one(t, server=None, name=NAME):
        return t.b.do("one %s %s %d" % (name, t.me, (server or t.server).port))

    def fails(t, what, errno, server, name=NAME):
        r = t.one(server, name)
        ok(what, r == -1 and t.b.errno == errno, "errno %d, %d ms" % (t.b.errno, t.b.us / 1000), *t.b.text)

    # ---- Cases

    def case_right(t):
        t.b.do("root " + t.ca.root())  # forgets the sessions
        t.b.state()
        ok("right name", t.one() == 0, "errno %d, %d ms" % (t.b.errno, t.b.us / 1000), *t.b.text, t.b.state())
        before = t.server.resumed
        ok("again, with the old session", t.one() == 0 and t.server.resumed == before + 1, "%d ms" % (t.b.us / 1000))

    def case_sessions(t):
        def old(s):  # None = no connection
            before = s.resumed
            return s.resumed > before if t.one(s) == 0 and (time.sleep(0.1), True)[1] else None

        t.b.do("root " + t.ca.root())
        end = time.time() + 8
        s = Listener(commands, context(t.ca.server(end=time.strftime("%Y%m%d%H%M%SZ", time.gmtime(end)))))
        ok("certificate that ends soon", [old(s), old(s)] == [False, True], t.b.errno)
        time.sleep(max(0, end + 3 - time.time()))
        ok("its session ends with it", old(s) is None and t.b.errno == ESTALE, t.b.errno)
        ok("another one", [old(t.server), old(t.server)] == [False, True], t.b.errno)
        now = time.time()
        t.b.do("time %d" % (now + 23.9 * 3600))
        ok("after 23.9 hours", old(t.server) is True, t.b.errno)
        t.b.do("time %d" % (now + 24.1 * 3600))
        ok("after 24.1 hours, used in between", [old(t.server), old(t.server)] == [False, True], t.b.errno)
        t.b.do("time %d" % time.time())

    def case_clock(t):
        ok("a time before 2026", t.b.do("time 1000000000") == -1 and t.b.errno == EINVAL, t.b.errno)
        begins = time.time() + 8
        start = time.strftime("%Y%m%d%H%M%SZ", time.gmtime(begins))
        s = Listener(commands, context(t.ca.server(start=start)))
        t.fails("valid in a few seconds", ESTALE, s)
        time.sleep(max(0, begins + 5 - time.time()))
        ok("valid now", t.one(s) == 0, t.b.errno)

    def case_wrong(t):
        make, listen = t.ca.server, lambda files: Listener(commands, context(files))
        t.fails("wrong name", ENXIO, t.server, "other.test")
        t.fails("the PC's address as the name", ENXIO, t.server, t.me)
        t.fails("expired", ESTALE, listen(make(end="20251231000000Z")))
        t.fails("not valid yet", ESTALE, listen(make(start="20390101000000Z")))
        t.fails("unknown root", EPERM, listen(Authority(t.folder.name, "b", "P-256").server()))
        fake = Authority(t.folder.name, "fake", "P-256")
        openssl("req", "-x509", "-new", "-key", fake.key, "-out", fake.pem, "-days", 3650, "-subj", "/CN=Test root a",
                "-addext", "basicConstraints=critical,CA:TRUE")
        t.fails("another root with the same name", EPERM, listen(fake.server()))
        own = pathlib.Path(t.folder.name) / "own"
        Authority.make_key(own.with_suffix(".key"), "P-256")
        openssl("req", "-x509", "-new", "-key", own.with_suffix(".key"), "-out", own.with_suffix(".pem"), "-not_before",
                "20250101000000Z", "-not_after", "20400101000000Z", "-subj", "/CN=" + NAME, "-addext", "subjectAltName=DNS:" + NAME)
        t.fails("signed by itself", EPERM, listen((own.with_suffix(".pem"), own.with_suffix(".key"))))
        new = context(t.files)
        new.maximum_version = ssl.TLSVersion.TLSv1_3
        new.minimum_version = ssl.TLSVersion.TLSv1_3
        t.fails("server with TLS 1.3 only", EPROTO, Listener(commands, new))
        t.fails("server without TLS", EPROTO, Listener(lambda c, n: (c.sendall(b"HTTP/1.1 400 no\r\n\r\n" * 9), c.recv(999))))
        t.fails("server that ends at once", ECONNRESET, Listener(lambda c, n: None))
        goodbye = bytes.fromhex("15 0303 0002 01 00")  # not encrypted yet, so anybody can send it
        t.fails("server that says goodbye in the handshake", EPROTO, Listener(lambda c, n: (c.recv(999), c.sendall(goodbye), c.recv(999))))
        ok("right name after all that", t.one() == 0, t.b.errno)

    def case_changed(t):
        for at in 50, 300, 500, 700:  # the error depends on what is there, for example the name of the root
            t.b.do("root " + t.ca.root())  # forgets the sessions
            p = changing(t.server.port, at)
            ok("byte %d of the handshake changed" % at, t.one(p) == -1 and t.b.errno in REFUSED, t.b.errno, *t.b.text)
        t.b.do("root " + t.ca.root())
        fd = t.open(changing(t.server.port, 50000))
        r = t.b.do("give %d 100000" % fd)
        ok("byte 50000 changed", r == -1 and t.b.errno == EBADMSG, t.b.errno, *t.b.text)
        t.b.do("close %d" % fd)

    def case_unsure(t):
        """A record that is not complete, or forged: no call may give anything of it"""
        there, go = threading.Event(), threading.Event()

        def silent(fd):
            return t.b.do("poll %d 100" % fd) == 0 and t.b.do("peek %d" % fd) == -1 and t.b.errno == EAGAIN

        def read(fd):
            got = []
            while (r := t.b.do("recv %d" % fd)) > 0:
                got.append(r)
            return sum(got), r, t.b.errno if r else 0

        def half(forged):
            def send(c, record, number):
                record = bytearray(record)
                if number == 1:
                    c.sendall(record[:-at])
                    there.set()
                    go.wait(20)
                    record = record[-at:]
                    record[0] ^= forged
                c.sendall(record)

            return send

        for cipher in "CHACHA20", "ECDSA-AES128-GCM-SHA256":
            s = Listener(commands, context(t.files, "ECDHE+" + cipher if cipher == "CHACHA20" else "ECDHE-" + cipher))
            for at in 1, 17, 5000, 16000:  # bytes of the second record that wait
                for forged in 0, 1:
                    go.clear()
                    there.clear()
                    fd = t.open(by_record(s.port, half(forged)))
                    t.b.do("ask %d end 40000" % fd)
                    first = 0
                    while first < 16384 and (r := t.b.do("recv %d" % fd)) > 0:
                        first += r
                    there.wait(20)
                    time.sleep(0.3)
                    quiet = silent(fd) and silent(fd)
                    go.set()
                    ready = t.b.do("poll %d 2000" % fd)
                    rest = read(fd)
                    want = (0, -1, EBADMSG) if forged else (40000 - 16384, 0, 0)
                    ok("%s, %s record, %d bytes late" % (cipher, "forged" if forged else "genuine", at),
                       first == 16384 and quiet and ready & 1 and rest == want, first, quiet, ready, rest)
                    if forged:
                        ok("still nothing", t.b.do("peek %d" % fd) == -1 and t.b.errno == EBADMSG, t.b.errno)
                    t.b.do("close %d" % fd)
                    fd = t.open(s)
                    ok("the next connection in its place", t.b.do("give %d 50000" % fd) == 0, t.b.errno, *t.b.text)
                    t.b.do("close %d" % fd)

    def case_end(t):
        fd = t.open()
        t.b.do("ask %d end 5000" % fd)
        got = []
        while (r := t.b.do("recv %d" % fd)) > 0:
            got.append(r)
        ok("server ends with a goodbye", sum(got) == 5000 and r == 0, got, r, t.b.errno)
        t.b.do("close %d" % fd)
        first = Listener(lambda c, n: (c.sendall(BIG[:50000]), c.unwrap()), t.server.tls)
        fd = t.open(first)
        time.sleep(0.5)
        r = t.b.do("receive %d 50000" % fd)
        ok("server that speaks first, to a program that is late", r == 0, r, t.b.errno, *t.b.text)
        t.b.do("close %d" % fd)
        fd = t.open()
        t.b.do("ask %d end 100" % fd)
        t.b.do("recv %d" % fd)
        # As with TCP, sending can still work for a moment after the other side has closed
        end = time.time() + 1
        while (r := t.b.do("send %d 100" % fd)) != -1 and time.time() < end:
            pass
        ok("sending after it", r == -1, t.b.errno)
        t.b.do("close %d" % fd)
        fd = t.open()
        t.b.do("ask %d cut 5000" % fd)
        got = []
        while (r := t.b.do("recv %d" % fd)) > 0:
            got.append(r)
        ok("server ends without one", sum(got) == 5000 and r == -1 and t.b.errno == ECONNRESET, got, r, t.b.errno)
        t.b.do("close %d" % fd)

    def case_api(t):
        fd = t.b.do("socket")
        ok("empty name", t.b.do("name %d" % fd) == -1 and t.b.errno == EINVAL, t.b.errno)
        ok("name with a slash", t.b.do("name %d a/b" % fd) == -1 and t.b.errno == EINVAL, t.b.errno)
        ok("name", t.b.do("name %d %s" % (fd, NAME)) == 0, t.b.errno)
        ok("listen()", t.b.do("listen %d" % fd) == -1 and t.b.errno == EOPNOTSUPP, t.b.errno)
        others = []  # as many as CYW_NET_TLS_CONNECTIONS has room for, and one more
        while len(others) < 8:
            others.append(t.b.do("socket"))
            if t.b.do("name %d %s" % (others[-1], NAME)):
                break
        ok("one connection too many", t.b.errno == ENFILE, t.b.errno, "room for %d" % len(others))
        t.b.do("close %d" % fd)
        for other in others:
            t.b.do("close %d" % other)
        fd = t.open()
        ok("shutdown()", t.b.do("shutdown %d" % fd) == -1 and t.b.errno == EOPNOTSUPP, t.b.errno)
        ok("name when connected", t.b.do("name %d %s" % (fd, NAME)) == -1 and t.b.errno == EINVAL, t.b.errno)
        t.b.do("close %d" % fd)

    def case_data(t):
        for cipher in "CHACHA20", "AES128-GCM-SHA256", "AES256-GCM-SHA384":
            s = Listener(commands, context(t.files, "ECDHE+" + cipher if cipher == "CHACHA20" else "ECDHE-ECDSA-" + cipher))
            fd = t.open(s)
            for what in "give", "take", "echo":
                r = t.b.do("%s %d %d" % (what, fd, MB))
                ok("1 MB %s, %s" % (what, s.cipher), r == 0, "errno %d, %d KB/s" % (t.b.errno, 1e6 * 1024 / t.b.us), *t.b.text)
            t.b.do("close %d" % fd)
        print("    ", t.b.state())

    def case_small(t):
        """Many small records, in the last socket: nothing that was there before may hide a fault"""
        others = []
        while (fd := t.b.do("socket")) >= 0:
            others.append(fd)
        t.b.do("close %d" % others.pop())
        fd = t.open()
        r = t.b.do("small %d 50000" % fd)
        ok("50 KB in small records", r == 0, "errno %d, %d ms" % (t.b.errno, t.b.us / 1000), *t.b.text)
        for fd in [fd, *others]:
            t.b.do("close %d" % fd)

    def case_slow(t):
        fd = t.open()
        ok("slow reader, 200 KB", t.b.do("give %d 200000 50" % fd) == 0, "errno %d, %d ms" % (t.b.errno, t.b.us / 1000))
        t.b.do("close %d" % fd)
        fd = t.open()
        t.b.do("ask %d give 300000" % fd)
        time.sleep(3)
        r = t.b.do("close %d" % fd)
        ok("closed with 300 KB on their way", r == 0 and t.one() == 0, t.b.errno)

    def case_kinds(t):
        for root, server, middle, groups in [("rsa4096", "rsa2048", "rsa2048", None), ("P-384", "P-384", "P-384", None),
                                             ("rsa4096", "rsa4096", "rsa4096", "secp384r1"), ("P-384", "P-256", "P-384", "prime256v1")]:
            ca = Authority(t.folder.name, "k" + root + server, root)
            t.b.do("root " + ca.root())
            t.b.state()
            s = Listener(commands, context(ca.server(server, intermediate=middle), groups=groups))
            r = t.one(s)
            ok("root %s, server %s %s" % (root, server, groups or ""), r == 0, "errno %d, %d ms" % (t.b.errno, t.b.us / 1000),
               *t.b.text, t.b.state())
        t.b.do("root " + t.ca.root())

    def case_many(t):
        before, times = t.b.state(), []
        fine = 0
        for i in range(30):
            if i % 5 == 0:
                t.b.do("root " + t.ca.root())
            fine += t.one() == 0
            times.append(t.b.us / 1000)
        after = t.b.state()
        ok("30 connections in a row", fine == 30, "%d good, %d to %d ms" % (fine, min(times), max(times)))
        ok("nothing lost", abs(before["free"] - after["free"]) < 3000 and not after["assert"], before["free"], after["free"])

    def case_beside(t):
        t.b.do("root " + t.ca.root())
        t.b.state()
        r = t.b.do("beside %s %s %d %d" % (NAME, t.me, t.server.port, t.plain.port))
        ok("a plain connection during a handshake", r > 0, "longest answer %d us, errno %d" % (r, t.b.errno), *t.b.text, t.b.state())

    def case_http(t):
        s = Listener(web, t.server.tls)
        url = "https://%s:%d/" % (NAME, s.port)
        for path, size in ("100", 100), ("300000", 300000), ("50000-", 50000):
            r = t.b.do("get " + url + path)
            ok("GET " + path, r == 200 and t.b.text[-1] == whole(BIG[:size]), r, t.b.errno, "%d ms" % (t.b.us / 1000), *t.b.text)
        ok("POST 200000", t.b.do("post %s 200000" % url) == 0, t.b.errno, "%d ms" % (t.b.us / 1000), *t.b.text)
        r = t.b.do("get https://other.test:%d/100" % s.port)
        ok("GET, wrong name", r == -1 and t.b.errno == ENXIO, r, t.b.errno)
        for agent in "", "test/1":
            r = t.b.do("get %sagent %s" % (url, agent))
            ok("User-Agent", r == 200 and t.b.text[-1] == whole((agent or "pico-http").encode()), agent or "of its own")
        r = t.b.do("get http://%s:%d/100" % (NAME, Listener(web).port))
        ok("GET without TLS", r == 200, r, t.b.errno)

    def case_again(t):
        """The server asks for a second handshake. OpenSSL gives up when it is told that there is none"""
        with socket.create_server(("", 0)) as free:
            port = free.getsockname()[1]
        chain, key = t.files
        with subprocess.Popen(["openssl", "s_server", "-accept", str(port), "-tls1_2", "-cert", chain, "-cert_chain", chain, "-key", key],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as p:
            time.sleep(0.5)
            fd = t.b.do("open %s %s %d" % (NAME, t.me, port))
            r = t.b.do("send %d 100" % fd)
            time.sleep(0.3)
            p.stdin.write(b"r\n")
            p.stdin.flush()
            end = t.b.do("recv %d" % fd), t.b.errno
            p.kill()
            told = p.stdout.read().decode(errors="replace").lower()
        ok("a second handshake is declined", r == 0 and "no renegotiation" in told and end == (-1, EPROTO), r, end, told[-300:])
        t.b.do("close %d" % fd)

    def case_reply(t):
        """A reply over HTTP with a record that is not complete, or forged: nothing may be known of it"""
        there, go = threading.Event(), threading.Event()
        head = b"HTTP/1.1 200 OK\r\nContent-Length: 20000\r\n\r\n"
        chunks = b"".join(b"1\r\n%c\r\n" % b for b in BIG[:2000])
        replies = {  # what, the records, the one that waits, size of the body, which is BIG
            "only the head": ([head, BIG[:16000], BIG[16000:20000]], 0, 20000),
            "the head and 16 KB": ([head + BIG[:16000], BIG[16000:20000]], 0, 20000),
            "the second part of the head": ([head[:30], head[30:] + BIG[:16000], BIG[16000:20000]], 1, 20000),
            "the body": ([head, BIG[:16384], BIG[16384:20000]], 1, 20000),
            "chunks of 1 byte": ([b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + chunks + b"0\r\n\r\n"], 0, 2000),
            "no HTTP": ([b"nonsense\r\n" * 1000], 0, None),
            "a head that is too long": ([b"HTTP/1.1 200 OK\r\nX: " + b"x" * 9000], 0, None),
        }

        def server(records):
            def serve(c, n):
                c.recv(4096)
                for r in records:
                    c.sendall(r)
                with contextlib.suppress(OSError):
                    c.recv(1)

            return Listener(serve, t.server.tls)

        def half(late, at, forged):
            def send(c, record, number):
                record = bytearray(record)
                if number == late:
                    c.sendall(record[:-at])
                    there.set()
                    go.wait(20)
                    record = record[-at:]
                    record[0] ^= forged
                c.sendall(record)

            return send

        for what, (records, late, size) in replies.items():
            for at in 1, 16, 17, len(records[late]) // 2:
                for forged in 0, 1:
                    go.clear()
                    there.clear()
                    proxy = by_record(server(records).port, half(late, at, forged))
                    fd = t.b.do("request https://%s:%d/" % (NAME, proxy.port))
                    if fd < 0:
                        ok("request", False, t.b.errno, "%d ms" % (t.b.us / 1000))
                        continue
                    end = time.time() + 20
                    while not there.wait(0.02) and time.time() < end:
                        t.b.do("poll %d 10" % fd)  # HTTP goes on only inside of calls
                    time.sleep(0.3)
                    known = what == "the body"
                    quiet = [t.b.do("status %d" % fd) == 200] if known else []
                    for _ in range(2):
                        if not known:
                            quiet.append(t.b.do("status %d" % fd) == -1 and t.b.errno == EAGAIN)
                        quiet.append(t.b.do("poll %d 100" % fd) == 0)
                        quiet.append(t.b.do("peek %d" % fd) == -1 and t.b.errno == EAGAIN)
                    go.set()
                    t.b.do("poll %d 5000" % fd)
                    r = 200 if known else t.b.do("status %d" % fd)
                    e, got = t.b.errno, 0
                    while r == 200 and (n := t.b.do("recv %d" % fd)) > 0:
                        got += n
                    end = (r, e if r < 0 else 0 if not n else t.b.errno, got)
                    if forged:
                        good = end[1:] == (EBADMSG, 0)
                    else:
                        good = end == (200, 0, size) if size else end[0] == -1 and end[1] in (EPROTO, EMSGSIZE)
                    ok("%s, %s, %d bytes late" % (what, "forged" if forged else "genuine", at), all(quiet) and good, quiet, *end)
                    t.b.do("close %d" % fd)

    def case_mqtt(t):
        s = Listener(broker, t.server.tls)
        r = t.b.do("mqtt %s %d %s 50" % (NAME, s.port, NAME))
        if r == -1 and t.b.errno == ENOSYS:
            return print("--   no MQTT in this build")
        ok("MQTT, 50 messages", r >= 0, r, t.b.errno, "%d ms" % (t.b.us / 1000), *t.b.text)
        ok("the broker saw a goodbye", (time.sleep(0.5), s.seen[-1:] == ["end"])[1], s.seen)
        r = t.b.do("mqtt %s %d other.test 1" % (NAME, s.port))
        ok("MQTT, wrong name", r == -1 and t.b.errno == ENXIO, r, t.b.errno)

    def special_two(t):
        t.b.do("root " + t.ca.root())
        r = t.b.do("two %s %s %d" % (NAME, t.me, t.server.port))
        ok("two connections at once, 300 KB in both directions of each", r == 0, t.b.errno, "%d ms" % (t.b.us / 1000), *t.b.text)

    def special_notime(t):
        t.fails("no time known", ETIME, t.server)
        t.b.do("time %d" % time.time())
        ok("with the time of the Pico", t.one() == 0, t.b.errno)

    def case_web(t):
        t.b.do("roots")
        url = "https://www.rfc-editor.org/rfc/rfc5246.txt"
        page = subprocess.run(["curl", "-sf", "-m", "30", url], capture_output=True, check=True).stdout
        r = t.b.do("get " + url)
        ok(url + ", the same as with curl", r == 200 and t.b.text[-1] == whole(page), r, t.b.errno, "%d ms" % (t.b.us / 1000), *t.b.text)
        r = t.b.do("get https://www.example.com/")
        ok("www.example.com, its root is not in tls_roots.h", r == -1 and t.b.errno == EPERM, r, t.b.errno)
        t.b.do("root " + t.ca.root())


def main():
    cases = [n[5:] for n in dir(Test) if n.startswith("case_")]
    if "--list" in sys.argv:
        print(*cases)
        return
    t = Test(Board(sys.argv[1]))
    for name in sys.argv[2:] or cases:
        getattr(t, ("special_" if name in ("notime", "two") else "case_") + name)()
    print("    ", t.b.state())
    ok("all", not bad)
    sys.exit(bool(bad))


if __name__ == "__main__":
    main()
