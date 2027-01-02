"""MQTT client of pico/mqtt with Mosquitto:  python tests/mqtt.py PORT [case ...] [--tls]

The board has the program tests/net, built with CYW_NET_MQTT, for --tls also with CYW_NET_TLS. The PC has to be on the same
network and needs mosquitto, mosquitto_pub, mosquitto_sub and mosquitto_passwd in PATH; without them nothing is tested. The
broker runs only during the test, with random passwords, and listens only inside of the PC: a forwarder lets the
board in, and nobody else. Name and password of the network are in ~/.cyw43-test-wifi, see tests/net.py. --list shows
the cases."""

import argparse, collections, contextlib, os, pathlib, re, secrets, shutil, signal, socket, struct
import subprocess, sys, tempfile, threading, time
import net
from net import Failed, Lost, note, ok, pattern

PROGRAMS = "mosquitto", "mosquitto_pub", "mosquitto_sub", "mosquitto_passwd"
REPLY_S = 15  # MQTT_REPLY_MS
cases = {}


def case(f):
    cases[f.__name__] = f
    return f


def free_port():
    with socket.create_server(("127.0.0.1", 0)) as s:
        return s.getsockname()[1]


def until(what, limit=20):
    """Waits until what() is true, and returns it"""
    end = time.time() + limit
    while not (r := what()) and time.time() < end:
        time.sleep(0.02)
    return r


def numbered(i, most):
    """The same message as in tests/net/mqtt_ops.c"""
    return b"%d:" % i + bytes([97 + i % 26]) * (i * 37 % most)


# ---- The PC's side ----------------------------------------------------------------------------------------------

Message = collections.namedtuple("Message", "topic qos retain data")


class Subscriber:
    """mosquitto_sub. Collects messages"""

    def __init__(s, broker, *filters, qos=1, options=()):
        args = [a for f in filters for a in ("-t", f)]
        s.messages, known = [], broker.count("Sending SUBACK")
        s.p = subprocess.Popen(["mosquitto_sub", "-q", str(qos), "-F", "%t %q %r %x", *args, *options],
                               env=broker.env, stdout=subprocess.PIPE)
        s.reader = threading.Thread(target=s.run, daemon=True)
        s.reader.start()
        if not until(lambda: broker.count("Sending SUBACK") > known):
            s.end()
            raise Failed("mosquitto_sub does not connect")

    def run(s):
        for line in s.p.stdout:
            topic, qos, retain, data = line.decode().rstrip("\n").split(" ")
            s.messages.append(Message(topic, int(qos), int(retain), bytes.fromhex(data)))

    def wait(s, count, limit=20):
        until(lambda: len(s.messages) >= count, limit)
        return s.messages[:]

    def end(s):
        s.p.terminate()
        s.p.wait()
        s.reader.join()
        s.p.stdout.close()


class Broker:
    """Mosquitto with one port for the board and one for the clients of the PC, both only inside of the PC"""

    def __init__(b, folder, files=None, more=""):
        b.folder, b.log, b.p = pathlib.Path(tempfile.mkdtemp(dir=folder)), "", None
        b.port, pc_port = free_port(), free_port()
        b.password, pc_password = secrets.token_hex(12), secrets.token_hex(12)
        passwords = b.folder / "passwords"
        passwords.write_text("board:%s\npc:%s\n" % (b.password, pc_password))
        passwords.chmod(0o600)
        subprocess.run(["mosquitto_passwd", "-U", passwords], check=True)
        tls = "certfile %s\nkeyfile %s\n" % files if files else ""
        b.config = b.folder / "mosquitto.conf"
        b.config.write_text(f"listener {b.port} 127.0.0.1\n{tls}listener {pc_port} 127.0.0.1\n"
                            f"allow_anonymous false\npassword_file {passwords}\n"
                            f"max_queued_messages 0\nlog_type all\nlog_dest stderr\n{more}")
        # The clients read their options from here, so the password is in no command line
        for name in "mosquitto_pub", "mosquitto_sub":
            (b.folder / name).write_text(f"-h 127.0.0.1\n-p {pc_port}\n-u pc\n-P {pc_password}\n")
        b.env = dict(os.environ, XDG_CONFIG_HOME=str(b.folder))
        b.start()

    def start(b):
        known = b.count(" running")
        b.p = subprocess.Popen(["mosquitto", "-c", b.config], stderr=subprocess.PIPE, text=True)
        threading.Thread(target=b.read, args=(b.p,), daemon=True).start()
        if not until(lambda: b.count(" running") > known):
            b.p.kill()
            raise Failed("mosquitto does not start: " + b.log[-500:])

    def read(b, p):
        for line in p.stderr:
            b.log += line

    def count(b, text):
        return b.log.count(text)

    def stop(b):
        b.p.terminate()
        try:
            b.p.wait(20)
        except subprocess.TimeoutExpired:
            b.p.kill()
            b.p.wait()
            raise Failed("mosquitto did not stop") from None

    def publish(b, topic, data, qos=1, retain=False):
        args = ["-s" if data else "-n", *["-r"] * retain]
        subprocess.run(["mosquitto_pub", "-t", topic, "-q", str(qos), *args], input=data, env=b.env, check=True)

    def publish_many(b, topic, messages, qos=1):
        """Returns at once"""
        def came():  # not those of the board, which sends at the same time
            return len(re.findall(r"Received PUBLISH from .*'%s'" % re.escape(topic), b.log))
        known = came()
        p = subprocess.Popen(["mosquitto_pub", "-t", topic, "-q", str(qos), "-l"], stdin=subprocess.PIPE, env=b.env)

        def feed():
            with contextlib.suppress(BrokenPipeError):
                p.stdin.write(b"".join(m + b"\n" for m in messages))
                p.stdin.flush()
                # At the end of its input it goes, even if it has not sent everything with QoS 0
                until(lambda: came() >= known + len(messages), 120)
                p.stdin.close()
            p.wait()

        threading.Thread(target=feed, daemon=True).start()


class Forwarder:
    """Stands between the network and the broker. Takes only the board, and can spoil its connections"""

    def __init__(f, me, board):
        f.board, f.to, f.pairs, f.frozen = board, None, [], False
        f.s = socket.create_server((me, 0))
        f.port = f.s.getsockname()[1]
        threading.Thread(target=f.run, daemon=True).start()

    def run(f):
        while True:
            try:
                c, (ip, _) = f.s.accept()
            except OSError:
                return
            b = socket.socket()
            for s in c, b:
                with contextlib.suppress(OSError):  # it may have ended already
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))  # close() resets it
                    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if ip != f.board or b.connect_ex(("127.0.0.1", f.to)):
                c.close()
                b.close()
                continue
            f.pairs.append((c, b))
            for way in (c, b), (b, c):
                threading.Thread(target=f.move, args=way, daemon=True).start()

    def move(f, a, b):
        with contextlib.suppress(OSError):  # the broker resets a connection if it closes before it has read our goodbye
            d = True
            while d:
                d = a.recv(65536)
                while f.frozen:
                    time.sleep(0.05)
                b.sendall(d)
        with contextlib.suppress(OSError):
            b.shutdown(socket.SHUT_WR)

    def cut(f):
        """Both sides see a connection that broke"""
        for pair in f.pairs:
            for s in pair:
                with contextlib.suppress(OSError):
                    s.shutdown(socket.SHUT_RD)  # wakes its thread
                s.close()
        f.pairs.clear()

    def end(f):
        f.cut()
        f.s.close()


class Bench:
    def __init__(t, board, folder, files):
        t.d, t.folder, t.files = board, folder, files
        t.way = Forwarder(board.pc, board.ip)
        t.broker, t.subscribers = None, []

    def use(t, more=""):
        """A fresh broker"""
        t.broker = Broker(t.folder, t.files, more)
        t.way.to = t.broker.port
        return t.broker

    def clean(t):
        t.way.frozen = False
        t.d.clean()
        for s in t.subscribers:
            s.end()
        t.subscribers.clear()
        t.way.cut()
        if t.broker and t.broker.p.poll() is None:
            t.broker.stop()

    def subscriber(t, *filters, **options):
        t.subscribers.append(Subscriber(t.broker, *filters, **options))
        return t.subscribers[-1]

    # The client of the board
    def open_command(t, client="board", user="board", password=None, keep=60, persistent=0, will=(), port=None):
        name = "board.test" if t.files else "-"
        words = [t.d.pc, port or t.way.port, name, client, user, password or t.broker.password, keep, persistent, *will]
        return "mqtt open " + " ".join(map(str, words))

    def open(t, **options):
        fd = int(t.d.do(t.open_command(**options)).words[0])
        t.d.fds.add(fd)
        t.d.do("timeout %d r 20000" % fd)
        return fd

    def refused(t, what, *reasons, **options):
        r = t.d.call(t.open_command(**options))
        if r.ok:
            t.d.fds.add(int(r.words[0]))
        ok(what, not r.ok and r.words[0] in reasons, *r.words, "%.0f ms" % (r.us / 1000))

    def publish(t, fd, topic, bytes, seed=0, qos=1, retain=0):
        t.d.do("mqtt publish %d %s %d %d %d %d" % (fd, topic, bytes, seed, qos, retain))

    def receive(t, fd):
        """topic, size, crc, flags"""
        w = t.d.do("mqtt receive %d" % fd).words
        return w[5], int(w[0]), w[1], " ".join(w[2:5])

    def subscribe(t, fd, filter, qos=1):
        return int(t.d.do("mqtt subscribe %d %s %d" % (fd, filter, qos)).words[0])

    def reconnect(t, fd, limit=30):
        """Until it works, as a program has to. Returns what it says, and the errors before"""
        end, errors = time.time() + limit, []
        while not (r := t.d.call("mqtt reconnect %d" % fd)).ok:
            errors.append(r.words[0])
            if time.time() > end:
                raise Failed("reconnect: " + " ".join(errors))
            time.sleep(0.2)
        return int(r.words[0]), errors

    def exchange(t, fd, count, most, qos=1):
        t.d.start("mqtt exchange %d up/x %d %d 0 %d 0 %d" % (fd, qos, most, count, count), 120)


def got(r):
    """The numbers in the answer of exchange"""
    return {k: int(v) for k, v in (w.split("=") for w in r.words if "=" in w)}


# ---- Cases ------------------------------------------------------------------------------------------------------


@case
def connect(t):
    "With and without user and password"
    t.use()
    fd = t.open()
    t.d.close(fd)
    ok("goodbye seen", until(lambda: t.broker.count("Received DISCONNECT from board")))
    t.refused("wrong password", "EACCES", password="wrong")
    t.refused("unknown user", "EACCES", user="nobody")
    t.refused("no user", "EACCES", user="-", password="-")
    t.refused("nobody listens", "ECONNREFUSED", port=free_port())
    for _ in range(20):
        t.d.close(t.open())
    ok("20 times open and close", True)
    t.broker.stop()
    t.use("allow_anonymous true\n")
    for client in "board", "-":
        fd = t.open(user="-", password="-", client=client)
        ok("anonymous, client id " + client, t.subscribe(fd, "a") == 1)
        t.d.close(fd)


@case
def qos(t):
    "Each QoS in both directions, and filters"
    b = t.use()
    fd = t.open()
    for most in 0, 1, 2:
        s = t.subscriber("up/#", qos=most)
        for q in 0, 1:
            t.publish(fd, "up/%d" % q, 100, q, q)
        want = [Message("up/%d" % q, min(q, most), 0, pattern(q, 100)) for q in (0, 1)]
        ok("the board sends with 0 and 1, asked for %d" % most, sorted(s.wait(2)) == want, [m[:3] for m in s.messages])
        s.end()
    for most in 0, 1:
        ok("subscribed with %d" % most, t.subscribe(fd, "down/#", most) == most)
        for q in 0, 1, 2:
            b.publish("down/%d" % q, pattern(q, 50), q)
            r = t.receive(fd)
            ok("sent to the board with %d" % q, r == ("down/%d" % q, 50, net.crc(pattern(q, 50)), "qos=%d retain=0 again=0" % min(q, most)), *r)
    t.subscribe(fd, "one/+/two")
    b.publish("one/x/y/two", b"no")
    b.publish("one/x/two", b"yes")
    ok("filter with +", t.receive(fd)[0] == "one/x/two")
    t.d.do("mqtt unsubscribe %d one/+/two" % fd)
    b.publish("one/x/two", b"no")
    b.publish("down/end", b"yes")
    ok("not subscribed any more", t.receive(fd)[0] == "down/end")


@case
def retained(t):
    "Messages that the broker keeps, in both directions"
    b = t.use()
    fd = t.open()
    t.publish(fd, "up/kept", 30, 5, retain=1)
    t.d.do("mqtt flush %d" % fd)
    s = t.subscriber("up/#")
    ok("the broker kept it", s.wait(1) == [Message("up/kept", 1, 1, pattern(5, 30))])
    t.publish(fd, "up/kept", 0, retain=1)
    t.d.do("mqtt flush %d" % fd)
    s = t.subscriber("up/#")
    t.publish(fd, "up/end", 1)
    ok("and forgot it", [m.topic for m in s.wait(1)] == ["up/end"])
    for i in range(40):
        b.publish("down/%02d" % i, pattern(i, 100), retain=True)
    t.subscribe(fd, "down/#")
    r = sorted(t.receive(fd) for _ in range(40))
    ok("40 kept messages for a new subscription", r == [("down/%02d" % i, 100, net.crc(pattern(i, 100)), "qos=1 retain=1 again=0") for i in range(40)])


@case
def will(t):
    "The last will: not after close(), but after a cut and a silent connection"
    t.use()
    s = t.subscriber("will", "mark")
    options = dict(will=("will", "gone", 1, 1), keep=10)
    t.d.close(t.open(**options))
    until(lambda: t.broker.count("Received DISCONNECT from board"))
    t.broker.publish("mark", b"1")
    ok("none after close()", [m.topic for m in s.wait(1)] == ["mark"])
    t.open(**options)
    t.way.cut()
    ok("after a cut", s.wait(2)[1:] == [Message("will", 1, 0, b"gone")], s.messages[1:])
    ok("and kept", t.subscriber("will").wait(1) == [Message("will", 1, 1, b"gone")])
    t.d.clean()
    fd = t.open(**options)
    start = time.time()
    t.way.frozen = True
    r = t.d.call("mqtt receive %d" % fd, 40)  # has a limit of 20 s
    while r.words[0] == "EAGAIN" and time.time() < start + 40:
        r = t.d.call("mqtt receive %d" % fd, 40)
    took = time.time() - start
    ok("the board notices a silent broker", r.words[0] == "ETIMEDOUT" and took < 7.5 + REPLY_S + 2, *r.words, "%.1f s" % took)
    ok("and the broker a silent board", len(s.wait(3)) == 3, "within 1.5 times 10 s and a little")


@case
def keepalive(t):
    "Nothing to say for a minute, with a keepalive of 5 s"
    b = t.use()
    fd = t.open(keep=5)
    t.subscribe(fd, "down/#")
    time.sleep(60)
    pings = b.count("Received PINGREQ from board"), b.count("Sending PINGRESP to board")
    ok("pings", 14 <= pings[0] <= 17 and pings[0] == pings[1], *pings)
    b.publish("down/x", b"there?")
    ok("still connected", t.receive(fd)[0] == "down/x" and b.count("New client connected") == 2)  # the PC is the other one


@case
def asleep(t):
    "The Pico does nothing for 30 s, with a keepalive of 5 s: nothing to read, more than there is room for, a dead broker"
    b = t.use()
    fd = t.open(keep=5)
    t.subscribe(fd, "down/#")
    for what, count in ("nothing comes", 0), ("nobody reads what comes", 200):
        if count:
            b.publish_many("down/x", [numbered(i, 1400) for i in range(count)])
        known = b.count("Received PINGREQ from board")
        t.d.do("hold 30000", 40)
        pings = b.count("Received PINGREQ from board") - known
        ok("pings while " + what, 6 <= pings <= 9, pings)
        t.d.start("mqtt exchange %d up/x 1 1400 0 20 0 %d" % (fd, count), 60)
        r = t.d.finish()
        ok("then all messages", r.ok and got(r)["in"] == count, *r.words)
    ok("on the same connection", b.count("New client connected from") == 2)  # the other one has sent the messages
    t.way.frozen = True
    t.d.do("hold 30000", 40)
    r = t.d.call("mqtt receive %d" % fd)
    ok("a dead broker is known afterwards", r.words[0] == "ETIMEDOUT" and r.us < 1e6, *r.words, "%.0f ms" % (r.us / 1000))


@case
def long(t):
    "Messages around the limits"
    b = t.use()
    fd = t.open()
    s = t.subscriber("up/#")
    rx = tx = 0
    sizes = 0, 1, 118, 119, 120, 1000, 1460, 2000, 4096 - 4 - 4
    for i, n in enumerate(sizes):
        t.publish(fd, "up/x", n, i)
    want = [pattern(i, n) for i, n in enumerate(sizes)]
    ok("up to 4092 bytes from the board", [m.data for m in s.wait(len(want))] == want, [len(m.data) for m in s.messages])
    t.d.fails("mqtt publish %d up/x 4089 0 1 0" % fd, "EMSGSIZE")
    t.subscribe(fd, "down/#")
    limit = (4096 if t.files else 8192) - 10 - len("down/x")
    for n in 0, 1, 1460, 4000, limit - 1500, limit - 1000, limit - 500, limit - 1, limit:
        b.publish("down/x", pattern(n, n))
        r = t.receive(fd)
        ok("%d bytes to the board" % n, r[1:3] == (n, net.crc(pattern(n, n))), *r)
    for n in limit + 1, 20000, 1000000:
        b.publish("down/x", bytes(n))
        r = t.d.call("mqtt receive %d" % fd)
        ok("%d bytes are too long" % n, r.words == ["EMSGSIZE", str(n), "down/x"], *r.words)
    b.publish("down/x", b"end")
    ok("and it goes on", t.receive(fd)[1] == 3)
    topic = "down/" + "t" * 250
    b.publish(topic, b"1")
    ok("topic with 255 characters", t.receive(fd)[0] == topic)
    b.publish(topic + "t", b"1")
    t.d.fails("mqtt receive %d" % fd, "EMSGSIZE")


@case
def many(t):
    "3000 messages in each direction at once: none lost, none twice, in order"
    b = t.use()
    fd = t.open()
    t.subscribe(fd, "down/#")
    for q, count, most in (1, 3000, 200), (1, 500, 1400), (0, 1000, 200):
        s = t.subscriber("up/#", qos=q)
        t.exchange(fd, count, most, q)
        b.publish_many("down/x", [numbered(i, most) for i in range(count)], q)
        r = t.d.finish()
        ok("QoS %d, %d messages of up to %d bytes, board" % (q, count, most), r.ok and got(r)["doubles"] == 0, *r.words, "%.1f s" % (r.us / 1e6))
        t.d.do("mqtt flush %d" % fd, 60)  # with QoS 1 up to 8 are on their way, and the next ones wait in the Pico
        ok("PC", [m.data for m in s.wait(count)] == [numbered(i, most) for i in range(count)], len(s.messages))
        s.end()


@case
def restart(t):
    "The broker stops and comes back"
    b = t.use()
    fd = t.open()
    t.subscribe(fd, "down/#")
    b.stop()
    t.d.fails("mqtt receive %d" % fd, "ECONNRESET")
    t.d.fails("mqtt publish %d up/x 5 0 1 0" % fd, "ECONNRESET")
    t.d.fails("mqtt reconnect %d" % fd, "ECONNREFUSED", "ECONNRESET")
    b.start()
    session, errors = t.reconnect(fd)
    ok("it forgot the subscription", session == 0, *errors)
    t.subscribe(fd, "down/#")
    b.publish("down/x", b"again")
    ok("subscribed again", t.receive(fd)[1] == 5)


def finish(t, fd, s, r, count, most):
    """Goes on with an exchange until everything is there. Returns the answers and the errors of the reconnects"""
    doubles, breaks, errors = 0, [], []
    while not r.ok:
        if r.words[0] in ("DATA", "STALL"):  # the connection still works, but messages are missing
            raise Failed(" ".join(r.words))
        breaks.append(r.words[0])
        g = got(r)
        doubles += g["doubles"]
        session, e = t.reconnect(fd)
        errors += e
        if not session:
            raise Failed("the session is gone")
        t.d.start("mqtt exchange %d up/x 1 %d %d %d %d %d" % (fd, most, g["out"], count, g["in"], count), 120)
        r = t.d.finish()
    doubles += got(r)["doubles"]
    t.d.do("mqtt flush %d" % fd, 60)
    numbers = until(lambda: len({m.data for m in s.messages}) == count and [m.data for m in s.messages])
    want = [numbered(i, most) for i in range(count)]
    ok("everything arrived at the PC", numbers and list(dict.fromkeys(numbers)) == want, "%d, %d twice" % (len(s.messages), len(s.messages) - count))
    ok("and at the board", got(r)["in"] == count, "%d twice" % doubles)
    note("ended with", *breaks, "- reconnects that failed:", *(errors or ["none"]))
    return breaks


@case
def cuts(t):
    "QoS 1 in both directions, and the connection breaks again and again"
    b = t.use()
    fd = t.open(persistent=1)
    t.subscribe(fd, "down/#")
    s, count, most, stop = t.subscriber("up/#"), 3000, 200, threading.Event()
    t.exchange(fd, count, most)
    b.publish_many("down/x", [numbered(i, most) for i in range(count)])

    def spoil():
        while not stop.wait(1.5):
            t.way.cut()

    spoiler = threading.Thread(target=spoil, daemon=True)
    spoiler.start()
    time.sleep(0.1)
    r = t.d.finish()
    threading.Timer(12, stop.set).start()
    try:
        breaks = finish(t, fd, s, r, count, most)
    finally:
        stop.set()
        spoiler.join()
    ok("it broke more than once", len(breaks) > 1, len(breaks))


@case
def restart_busy(t):
    "The broker restarts in the middle of QoS 1 in both directions, and keeps its sessions in a file"
    b = t.use("persistence true\npersistence_location %s/\n" % tempfile.mkdtemp(dir=t.folder))
    fd = t.open(persistent=1)
    t.subscribe(fd, "down/#")
    s, count, most = t.subscriber("up/#", options=("-i", "pc-sub", "-c")), 2000, 200
    b.publish_many("down/x", [numbered(i, most) for i in range(count)])
    until(lambda: b.count("Received PUBLISH from") >= count)
    t.exchange(fd, count, most)
    time.sleep(1)
    b.stop()
    time.sleep(1)
    b.start()
    breaks = finish(t, fd, s, t.d.finish(), count, most)
    ok("it broke", len(breaks) > 0)


@case
def away(t):
    "1500 messages wait for the board while it is not there"
    b = t.use()
    fd = t.open(persistent=1)
    t.subscribe(fd, "down/#")
    t.d.close(fd)
    until(lambda: b.count("Received DISCONNECT from board"))
    b.publish_many("down/x", [numbered(i, 100) for i in range(1500)])
    until(lambda: b.count("Received PUBLISH from") >= 1500)
    r = t.d.do(t.open_command(persistent=1))
    fd = int(r.words[0])
    t.d.fds.add(fd)
    r = t.d.call("mqtt exchange %d up/x 1 100 0 0 0 1500" % fd, 60)
    ok("all of them, in order", r.ok and got(r)["in"] == 1500 and not got(r)["doubles"], *r.words, "%.1f s" % (r.us / 1e6))


@case
def taken_over(t):
    "Another client comes with the same id"
    b = t.use()
    s = t.subscriber("will")
    fd = t.open(will=("will", "gone", 0, 0))
    t.subscribe(fd, "down/#")
    other = t.subscriber("x", options=("-i", "board"))
    t.d.fails("mqtt receive %d" % fd, "ECONNRESET")
    ok("the broker sent the will", [m.data for m in s.wait(1)] == [b"gone"])
    other.end()
    session, errors = t.reconnect(fd)
    ok("the board takes it back", session == 0 and t.subscribe(fd, "down/#") == 1, *errors)
    if t.files:
        return note("SKIPPED: a second connection of the board, TLS has memory for one")
    second = t.open()
    t.d.fails("mqtt receive %d" % fd, "ECONNRESET")
    t.subscribe(second, "down/#")
    b.publish("down/x", b"1")
    ok("two connections of the board with one id: the new one works", t.receive(second)[0] == "down/x")


def run(t, name):
    print("--", name + ":", cases[name].__doc__, flush=True)
    start = time.time()
    try:
        cases[name](t)
    except Lost as e:
        ok(name, False, e)
        note("it is back, reset: " + t.d.recover())
        prepare(t.d, t.files)
    except (Failed, OSError, subprocess.SubprocessError) as e:
        ok(name, False, type(e).__name__, e)
    try:
        if t.d.command:
            t.way.cut()
            t.d.finish()
        t.clean()
    except Lost as e:
        ok(name, False, "after it", e)
        note("it is back, reset: " + t.d.recover())
        prepare(t.d, t.files)
        t.clean()
    except Failed as e:
        ok(name, False, "after it", e)
    t.d.check()
    note("%.1f s" % (time.time() - start))


authority = None


def prepare(d, files):
    if files:
        d.do("mqtt root %s %d" % (authority.root(), time.time()))


def main():
    global authority
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("port", nargs="?", metavar="PORT")
    p.add_argument("cases", nargs="*", metavar="case", help="without: all")
    p.add_argument("--tls", action="store_true", help="the board uses TLS, with a CA made for the run")
    p.add_argument("--list", action="store_true", help="show the cases")
    a = p.parse_args()
    if a.list:
        for name, f in cases.items():
            print("%-14s%s" % (name, f.__doc__))
        return
    if not a.port:
        p.error("PORT")
    if unknown := set(a.cases) - set(cases):
        p.error("unknown cases: " + " ".join(sorted(unknown)))
    if missing := [n for n in PROGRAMS if not shutil.which(n)]:
        sys.exit("nothing was tested, not in PATH: " + " ".join(missing))
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))  # so that the broker ends too
    board = net.Board(a.port, "~/.cyw43-test-wifi")
    with tempfile.TemporaryDirectory() as folder:
        files = None
        if a.tls:
            from tls import Authority
            authority = Authority(folder, "a", "P-256")
            files = authority.server()
            prepare(board, files)
        t = Bench(board, folder, files)
        try:
            for name in a.cases or cases:
                run(t, name)
        finally:
            t.clean()
            t.way.end()
            board.end()
    print("ALL OK" if not net.bad else "%d FAILED" % net.bad)
    sys.exit(net.bad > 0)


if __name__ == "__main__":
    main()
