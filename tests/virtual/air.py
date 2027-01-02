"""Access point and network for virtual boards, which are programs of this PC:

    python tests/virtual/air.py [options] -- tests/net.py PORT tcp_client     one board, and a test with it
    python tests/virtual/air.py --boards 2                                    boards to play with, until Ctrl-C

PORT in the command is the serial port of the first board, PORT2 that of the second. The sockets of a Python program are in the
network of the boards (sockets.py), and its home folder has the made-up name and password of this network. Nothing reaches a real
network. Needs PICO_SDK_PATH, and the Python packages cryptography and, for the tests, pyserial. control.py gives commands while it runs."""
import argparse, asyncio, collections, contextlib, errno, json, os, pathlib, random, resource, shutil, signal, socket, struct, sys, tempfile, time
from access_point import AccessPoint
from network import LOOPBACK, Network, build
from radio import Air, Trouble

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
NAME, PASSWORD = "virtual air", "made-up password"
END_S = 10  # so long a program has to end by itself


class World:
    """Air, access points and network in one event loop, with a folder for their sockets: air, control"""

    def __init__(w, loop, folder, trouble, log, more_points=(), **options):
        """more_points: (channel, dbm) of each access point after the first. All have one name and one network behind them"""
        w.loop, w.folder, w.trouble, w.log = loop, folder, trouble, log
        numbers = random.Random("%d keys" % trouble.seed)
        w.air = Air(loop, os.path.join(folder, "air"), trouble, log)
        w.network = Network(loop, trouble, w.to_boards, numbers, log, options.pop("lease_s", 86400), options.pop("capture", None))
        alike = {n: options[n] for n in ("mixed", "security", "by_hash", "wants_token", "as_vendor") if n in options}
        places = [options] + [dict(alike, channel=channel, dbm=dbm, address=bytes.fromhex("021a110001%02x" % n))
                              for n, (channel, dbm) in enumerate(more_points)]
        w.points = []
        for place in places:
            w.points.append(AccessPoint(loop, w.air, numbers, NAME.encode(), PASSWORD.encode(), w.network.receive, log,
                                        has_keys=lambda s, n=len(w.points): w.has_joined(n, s), **place))
        w.point = w.points[0]
        w.tasks = set()

    def to_boards(w, packet):
        for p in w.points:
            p.send_packet(packet)

    def has_joined(w, n, station):
        """The others hear of it through the network, as access points of one network do"""
        for p in w.points[:n] + w.points[n + 1:]:
            if old := p.stations.get(station.address):
                p.forget(old)

    async def start(w, library):
        w.network.gateway.start(library)
        w.control = await asyncio.start_unix_server(w.commands, os.path.join(w.folder, "control"))
        w.proxy = socket.create_server((LOOPBACK, 0), backlog=128)
        w.proxy.setblocking(False)
        w.keep(w.proxy_accepts())
        for p in w.points:
            p.switch_on()

    def keep(w, work):
        task = w.loop.create_task(work)
        w.tasks.add(task)
        task.add_done_callback(w.done)

    def done(w, task):
        w.tasks.discard(task)
        if not task.cancelled() and (e := task.exception()):
            raise e

    def close(w):
        for p in w.points:
            if p.on:
                p.switch_off()
        w.network.gateway.close()
        w.air.close()
        w.control.close()
        for task in w.tasks:
            task.cancel()
        w.proxy.close()

    # ---- SOCKS 5 (RFC 1928), for curl too

    async def proxy_accepts(w):
        while True:
            s, _ = await w.loop.sock_accept(w.proxy)
            w.keep(w.proxy_serves(s))

    async def proxy_serves(w, s):
        async def read(n):
            data = b""
            while len(data) < n:
                part = await w.loop.sock_recv(s, n - len(data))
                if not part:
                    raise ConnectionResetError
                data += part
            return data
        try:
            await read((await read(2))[1])
            await w.loop.sock_sendall(s, b"\5\0")
            _, what, _, kind = await read(4)
            host = socket.inet_ntoa(await read(4)) if kind == 1 else (await read((await read(1))[0])).decode() if kind == 3 else ""
            port, = struct.unpack(">H", await read(2))
            try:
                socket.inet_aton(host)
            except OSError:
                what = 0
            e = await w.network.gateway.connect(s, (host, port)) if what == 1 else errno.EOPNOTSUPP
            answer = {0: 0, errno.ECONNREFUSED: 5, errno.EHOSTUNREACH: 4, errno.EOPNOTSUPP: 7}.get(e, 1)
            await w.loop.sock_sendall(s, bytes([5, answer, 0, 1]) + bytes(6))
        except OSError:
            s.close()
            return
        if e:
            s.close()
        else:
            w.network.gateway.go(s)

    # ---- commands

    async def commands(w, reader, writer):
        bound = []
        while line := await reader.readline():
            values = json.loads(line)
            try:
                answer = w.command(bound, **values)
                if asyncio.iscoroutine(answer):
                    answer = await answer
            except (ValueError, TypeError) as e:
                answer = {"error": str(e)}
            writer.write(json.dumps(answer or {}).encode() + b"\n")
            await writer.drain()
        for kind, port in bound:
            w.network.gateway.unbind(kind, port)
        writer.close()

    def command(w, bound, command, **v):
        g, p = w.network.gateway, w.points[int(v.pop("point", 0))]
        if command == "set":
            for name, value in v.items():
                w.trouble.set(name, value)
        elif command == "status":
            return dict(w.air.count | sum((q.count for q in w.points), collections.Counter()) | w.network.count,
                        stations=[sum(s.up for s in q.stations.values()) for q in w.points], on=[q.on for q in w.points])
        elif command == "group_keys":
            p.change_group_key()
        elif command == "pair_keys":
            p.new_pair_keys()
        elif command == "off" and p.on:
            p.switch_off()
        elif command == "on" and not p.on:
            p.switch_on()
        elif command == "throw_out":
            for s in list(p.stations.values()):
                p.throw_out(s, int(v.get("reason", 2)))
        elif command == "asleep":
            for s in p.stations.values():
                p.sleeps(s, True)
        elif command == "rts":
            for b in w.air.boards.values():
                w.air.ask(b, **v)
        elif command == "junk":
            for b in w.air.boards.values():
                w.air.junk(b)
        elif command == "signal":
            p.dbm = int(v["dbm"])
        elif command == "goodbye":
            p.forge_goodbye()
        elif command == "goodbye_all":
            p.manage_all(0xc0, struct.pack("<H", 2), bytes(16) if v.get("forged") else None)
        elif command == "beacon":
            p.forge(**v)
        elif command == "ping":
            return w.ping(**v)
        elif command == "group":
            w.network.send_group(int(v["from_port"]), v["to"], int(v["port"]), bytes.fromhex(v["data"]))
        elif command == "groups":
            sent = list(w.network.groups)
            w.network.groups.clear()
            return {"datagrams": sent}
        elif command == "mac":
            return {"mac": mac.hex(":") if (mac := w.network.macs.get(v["to"])) else "no entry"}
        elif command == "proxy":
            return {"port": w.proxy.getsockname()[1]}
        elif command == "who":
            return {"board": g.sources.get((v["kind"], v["port"]))}
        elif command == "window":
            g.window(v["port"], v["bytes"])
        elif command == "read":
            g.was_read(tuple(v["board"]), v["bytes"])
        elif command == "port":
            return {"real": g.datagram_flow(v["ip"], v["port"], v["pc_port"]).real_port}
        elif command == "bind":
            free = g.bind(v["kind"], v["port"], v["real"])
            if free:
                bound.append((v["kind"], v["port"]))
            return {"free": free}
        else:
            raise ValueError("not possible now: " + command)

    async def ping(w, to, size=56, limit_s=1):
        seconds = await w.network.ping(to, int(size), float(limit_s))
        return {"ms": None if seconds is None else round(seconds * 1000, 3)}


def open_folder(folder):
    """With what programs look for in their home: see tests/net.py"""
    pathlib.Path(folder, ".cyw43-test-wifi").write_text("%s\n%s\n" % (NAME, PASSWORD))


def environment(folder, proxy):
    """Of a program in the network of the boards"""
    return dict(os.environ, CYW_AIR=folder, HOME=folder, ALL_PROXY="socks5h://%s:%d" % (LOOPBACK, proxy), NO_PROXY=LOOPBACK + ",localhost",
                PATH="%s:%s" % (HERE / "bin", os.environ["PATH"]))


async def stop(process):
    """Comes back when it has ended"""
    if process.returncode is None:
        process.terminate()
    try:
        await asyncio.wait_for(process.wait(), END_S)
    except TimeoutError:
        process.kill()
        await process.wait()


def last_words(folder, boards):
    """For a run that has failed: how its boards have ended, if not because they were told to, and what they said"""
    for n, board in enumerate(boards):
        said = pathlib.Path(folder, "board%d" % n, "said")  # not there with --verbose
        text = said.read_text(errors="replace").rstrip() if said.exists() else ""
        if board.returncode:
            print("board %d has ended by itself with %d" % (n, board.returncode), file=sys.stderr)
        if text:
            print("board %d said:\n%s" % (n, text), file=sys.stderr)
    sys.stderr.flush()


async def run(a, folder):
    """Nothing it has started outlives it. A program that looked for its board after that could find the board of another run: its
    port has a name of the system, /dev/ttys..., and the next one gets the same"""
    loop = asyncio.get_running_loop()
    began = time.monotonic()

    def log(text):
        if a.verbose:
            print("air %8.3f  %s" % (time.monotonic() - began, text), file=sys.stderr, flush=True)
    over = loop.create_future()

    def end(code):
        if not over.done():
            over.set_result(code)

    def wrong(loop, context):  # nothing may go on after a mistake here
        loop.default_exception_handler(context)
        end(1)
    loop.set_exception_handler(wrong)
    for s in signal.SIGINT, signal.SIGTERM, signal.SIGHUP:
        loop.add_signal_handler(s, end, 0 if s == signal.SIGINT and not a.command else 128 + s)

    async def watch_board(board):
        await board.wait()
        end(1)

    async def watch_command(command):
        end(await command.wait())
    trouble = Trouble()
    trouble.set("seed", a.seed)
    for one in a.trouble:
        trouble.set(*one.split("=", 1))
    more = [tuple(int(x) for x in one.split(":")) for one in a.point]
    w = World(loop, folder, trouble, log, more, channel=a.channel, mixed=a.mixed, security=a.security, by_hash=not a.hunting, wants_token=a.token, lease_s=a.lease, capture=a.capture)
    await w.start(build(folder))
    boards, commands, ports, held, code = [], [], [], [], 1
    try:
        for n in range(a.boards):
            state = os.path.join(folder, "board%d" % n)
            os.mkdir(state)
            tape = ["--record", os.path.join(a.record, "board%d" % n)] if a.record else []
            with contextlib.nullcontext() if a.verbose else open(os.path.join(state, "said"), "wb") as said:
                b = await asyncio.create_subprocess_exec(a.board, w.air.path, str(n), state, "--seed", str(a.seed), *tape,
                                                         stdout=asyncio.subprocess.PIPE, stderr=said)
            boards.append(b)
            port = (await asyncio.wait_for(b.stdout.readline(), 20)).decode().strip()
            if not port:
                sys.exit("board %d does not start" % n)
            ports.append(port)
            # While this is open no other board gets the name, even if this one is killed
            held.append(os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK))
            w.keep(watch_board(b))
        if a.command:
            names = {"PORT" + (str(n + 1) if n else ""): port for n, port in enumerate(ports)}
            command = [names.get(c, c) for c in a.command]
            if command[0].endswith(".py"):
                command = [sys.executable, str(HERE / "sockets.py"), *command]
            p = await asyncio.create_subprocess_exec(*command, env=environment(folder, w.proxy.getsockname()[1]))
            commands.append(p)
            w.keep(watch_command(p))
        else:
            print("folder for control.py: %s\nboards: %s" % (folder, " ".join(ports)), flush=True)
        code = await over
    finally:
        end(1)
        for p in commands + boards:  # first the command, which may wait for its board
            await stop(p)
        if any(b.returncode for b in boards):  # also if the command has not noticed it
            code = code or 1
        if code:
            last_words(folder, boards)
        for f in held:
            os.close(f)
        if a.status:
            for name, value in sorted(w.command([], "status").items()):
                print("air  %-40s %s" % (name, value))
        w.close()
    return code


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("command", nargs="*", help="after --, a program and its arguments. Without: until Ctrl-C")
    p.add_argument("--boards", type=int, default=1)
    p.add_argument("--board", default=str(ROOT / "build/virtual/board"), metavar="PROGRAM", help="made by tests/virtual/build.py")
    p.add_argument("--channel", type=int, default=6)
    p.add_argument("--point", action="append", default=[], metavar="CHANNEL:DBM",
                   help="one more access point of the same name and network, and how strong the boards hear it. The first has -40")
    p.add_argument("--mixed", action="store_true", help="WPA and WPA2, with TKIP for the frames to everybody")
    p.add_argument("--security", choices=("wpa2", "wpa3", "both"), default="wpa2", help="of all access points")
    p.add_argument("--hunting", action="store_true", help="WPA3 without hash-to-element, as older access points have it")
    p.add_argument("--token", action="store_true", help="WPA3 wants a token back from each station first, as if it had much to do")
    p.add_argument("--lease", type=int, default=86400, metavar="SECONDS", help="of DHCP")
    p.add_argument("--seed", type=int, default=1, help="of keys, trouble and the order in the boards")
    p.add_argument("--capture", metavar="FILE", help="the packets of the network, for tcpdump -r and Wireshark")
    p.add_argument("--record", metavar="FOLDER", help="what the boards get, for board --replay FOLDER/board0")
    p.add_argument("--trouble", action="append", default=[], metavar="NAME=VALUE", help="see Trouble in radio.py, like lost_to=5")
    p.add_argument("--status", action="store_true", help="at the end: what was counted")
    p.add_argument("--verbose", action="store_true", help="what air and boards say, at once. Without it a run that fails shows at its end what its boards said")
    a = p.parse_args()
    _, most = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(8192, most), most))
    folder = tempfile.mkdtemp(prefix="air")
    try:
        open_folder(folder)
        code = asyncio.run(run(a, folder))
    finally:
        shutil.rmtree(folder)
    sys.exit(code)


if __name__ == "__main__":
    main()
