"""The network behind the access point of virtual boards: 192.0.2.0/24 (a network for documentation, RFC 5737, no real one)

    192.0.2.1     the router: DHCP, DNS for the names in NAMES, the time, ping
    192.0.2.2     the PC. Its TCP and UDP ports are those of 127.0.0.1 of the real PC, see Gateway
    192.0.2.3     a time server whose clock is AHEAD_S ahead, so that a test sees who was asked. DHCP names it
    192.0.2.10 ...  the boards, in the order in which they come

Nothing leaves the real PC: packets to other networks are refused by the router."""
import asyncio, collections, ctypes, errno, os, pathlib, socket, struct, subprocess, time

ROOT = pathlib.Path(__file__).resolve().parents[2]
ROUTER, PC, CLOCK, EVERYBODY, FIRST_BOARD = "192.0.2.1", "192.0.2.2", "192.0.2.3", "255.255.255.255", 10
AHEAD_S = 1000
PREFIX, MASK, BROADCAST = "192.0.2.", "255.255.255.0", "192.0.2.255"
MACS = {ROUTER: bytes.fromhex("021a11000001"), PC: bytes.fromhex("021a11000002"),  # the router is the access point
        CLOCK: bytes.fromhex("021a11000003")}
NAMES = {"router.test": ROUTER, "pc.test": PC, "example.com": PC, "pool.ntp.org": ROUTER, "ahead.test": CLOCK}
ALL = b"\xff" * 6
ARP, IP, ICMP, TCP, UDP = b"\x08\x06", b"\x08\x00", 1, 6, 17
FIN, SYN, RST, PUSH, ACKED = 1, 2, 4, 8, 16
LOOPBACK = "127.0.0.1"
FLOWS = 2000  # UDP, so many pairs of ports are remembered


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(">%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff


def pseudo(source, to, protocol, size):
    return socket.inet_aton(source) + socket.inet_aton(to) + struct.pack(">HH", protocol, size)


def number(ip):
    """As lwIP has an address"""
    return int.from_bytes(socket.inet_aton(ip), "little")


class Bad(Exception):
    """A packet that is not right"""


class Capture:
    """A file for tcpdump and Wireshark, with the packets that arrive: those that got lost are not in it"""

    def __init__(c, path):
        c.file = open(path, "wb")
        c.file.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))

    def passes(c, deliver):
        def both(packet):
            now = time.time()
            c.file.write(struct.pack("<IIII", int(now), int(now % 1 * 1e6), len(packet), len(packet)) + packet)
            deliver(packet)
        return both


class Wire:
    """Between the access point and the network, with trouble. way: "to" or "from" the boards"""

    def __init__(w, loop, trouble, count, way, deliver):
        w.loop, w.trouble, w.count, w.way, w.deliver = loop, trouble, count, way.encode(), deliver
        w.last, w.held = 0, None

    def send(w, packet):
        t = w.trouble
        if t.hits("drop", w.way):
            w.count["dropped " + w.way.decode()] += 1
            return
        if t.hits("double", w.way):
            w.count["doubled " + w.way.decode()] += 1
            w.later(packet)
        if not w.held and t.hits("swap", w.way):
            w.count["swapped " + w.way.decode()] += 1
            w.held = packet, w.loop.call_later(0.05, w.release)
            return
        w.later(packet)
        w.release()

    def release(w):
        if w.held:
            (packet, timer), w.held = w.held, None
            timer.cancel()
            w.later(packet)

    def later(w, packet):
        t = w.trouble
        if not t.delay_ms and not t.jitter_ms and w.last <= w.loop.time():
            w.deliver(packet)
            return
        w.last = max(w.last, w.loop.time() + (t.delay_ms + (t.jitter_ms and t.jitter_ms * t.draw("jitter", w.way))) / 1000)
        w.loop.call_at(w.last, w.deliver, packet)


class Network:
    """send(ethernet) is the way to the access point, receive(ethernet) the one from it"""

    def __init__(n, loop, trouble, send, random, log, lease_s=86400, capture=None):
        n.loop, n.random, n.log, n.lease_s = loop, random, log, lease_s
        n.count = collections.Counter()
        through = Capture(capture).passes if capture else lambda deliver: deliver
        n.to_boards = Wire(loop, trouble, n.count, "to", through(send))
        n.from_boards = Wire(loop, trouble, n.count, "from", through(n.take))
        n.macs, n.waiting, n.leases, n.pings = {}, {}, {}, {}
        n.groups = collections.deque(maxlen=1000)  # datagrams of boards to multicast groups, for the command "groups"
        n.identity = 0
        n.gateway = Gateway(n)

    def receive(n, ethernet):
        n.from_boards.send(ethernet)

    def take(n, ethernet):
        kind, data = ethernet[12:14], ethernet[14:]
        try:
            if kind == ARP:
                n.arp(data)
            elif kind == IP:
                n.ip(ethernet, data)
        except (Bad, struct.error, IndexError) as e:
            n.count["bad packets"] += 1
            n.log("a bad packet from %s: %s" % (ethernet[6:12].hex(":"), e))

    # ---- addresses

    def arp(n, data):
        what, mac, ip, _, wanted = struct.unpack_from(">8s6s4s6s4s", data)
        ip, wanted = socket.inet_ntoa(ip), socket.inet_ntoa(wanted)
        if what[:6] != bytes.fromhex("000108000604"):
            raise Bad("ARP " + what.hex())
        if ip.startswith(PREFIX) and ip not in MACS:
            n.macs[ip] = mac
            for packet in n.waiting.pop(ip, ()):
                n.to_boards.send(mac + packet)
        if what[7] == 1 and wanted in MACS and ip != wanted:
            n.to_boards.send(mac + MACS[wanted] + ARP + what[:7] + b"\2" + MACS[wanted] + socket.inet_aton(wanted)
                             + mac + socket.inet_aton(ip))

    def send_ip(n, source, to, protocol, data, mac=None):
        n.identity = (n.identity + 1) & 0xffff
        head = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(data), n.identity, 0x4000, 64, protocol, 0,
                           socket.inet_aton(source), socket.inet_aton(to))
        n.send_packet(source, to, head[:10] + struct.pack(">H", checksum(head)) + head[12:] + data, mac)

    def send_packet(n, source, to, packet, mac=None):
        rest = MACS[source] + IP + packet
        mac = mac or (ALL if to in (EVERYBODY, BROADCAST) else n.macs.get(to))
        if mac:
            n.to_boards.send(mac + rest)
        elif to in n.waiting:
            n.waiting[to].append(rest)
        else:
            n.waiting[to] = collections.deque([rest], 16)
            n.ask_mac(source, to, 3)

    def ask_mac(n, source, to, tries):
        if to not in n.waiting:
            return
        if not tries:
            del n.waiting[to]
            return
        n.to_boards.send(ALL + MACS[source] + ARP + bytes.fromhex("0001080006040001") + MACS[source]
                         + socket.inet_aton(source) + bytes(6) + socket.inet_aton(to))
        n.loop.call_later(1, n.ask_mac, source, to, tries - 1)

    # ---- IP

    def ip(n, ethernet, p):
        size, pieces = struct.unpack_from(">H2xH", p, 2)
        protocol, source, to = p[9], socket.inet_ntoa(p[12:16]), socket.inet_ntoa(p[16:20])
        head = (p[0] & 15) * 4
        if p[0] >> 4 != 4 or head < 20 or not head <= size <= len(p) or checksum(p[:head]):
            raise Bad("its IP header")
        if pieces & 0x3fff:
            raise Bad("a piece of a packet, they are not put together here")
        data = p[head:size]
        mac = ethernet[6:12]
        group = to in (EVERYBODY, BROADCAST) or 224 <= p[16] < 240
        if not group and ethernet[:6] not in MACS.values():
            raise Bad("its Ethernet address is not that of %s" % to)
        if protocol == UDP:
            n.udp(source, to, data, mac)
        elif group or not source.startswith(PREFIX):
            return
        elif to not in MACS:
            n.count["to other networks"] += 1
            n.log("%s to %s: there are no other networks" % (source, to))
            n.send_ip(ROUTER, source, ICMP, n.icmp(b"\3\0", bytes(4) + p[:head + 8]))
        elif protocol == ICMP:
            n.ping_came(source, to, data)
        elif protocol == TCP and to == PC:
            n.gateway.tcp(source, p[:size], data)

    def icmp(n, kind, rest):
        return kind + struct.pack(">H", checksum(kind + b"\0\0" + rest)) + rest

    def ping_came(n, source, to, data):
        if checksum(data):
            raise Bad("the checksum of ICMP")
        if data[0] == 8:
            n.count["pings from boards"] += 1
            n.send_ip(to, source, ICMP, n.icmp(b"\0\0", data[4:]))
        elif data[0] == 0 and (answer := n.pings.pop(data[4:], None)) and not answer.done():
            answer.set_result(True)

    async def ping(n, ip, size=56, limit_s=1):
        """Seconds, or None without an answer"""
        rest = n.random.randbytes(4 + size)
        n.pings[rest] = answer = n.loop.create_future()
        began = time.monotonic()
        n.send_ip(PC, ip, ICMP, n.icmp(b"\x08\0", rest))
        try:
            await asyncio.wait_for(answer, limit_s)
            return time.monotonic() - began
        except TimeoutError:
            return None
        finally:
            n.pings.pop(rest, None)

    # ---- UDP

    def udp(n, source, to, data, mac):
        from_port, port, size, proof = struct.unpack_from(">4H", data)
        if not 8 <= size <= len(data):
            raise Bad("the length of UDP")
        data = data[:size]
        if proof and checksum(pseudo(source, to, UDP, size) + data):
            raise Bad("the checksum of UDP")
        data = data[8:]
        group = to not in MACS
        if port == 67:
            n.dhcp(data, mac)
        elif not source.startswith(PREFIX):
            raise Bad("UDP from %s" % source)
        elif to == ROUTER and port == 53:
            n.send_udp(ROUTER, 53, source, from_port, n.dns(data))
        elif to in (ROUTER, CLOCK) and port == 123:
            n.send_udp(to, 123, source, from_port, n.time(data, AHEAD_S if to == CLOCK else 0))
        elif 224 <= socket.inet_aton(to)[0] < 240:
            n.groups.append((source, from_port, to, port, data.hex()))
        elif to == PC or group and to in (EVERYBODY, BROADCAST):
            n.gateway.udp(source, from_port, port, data, group)
        elif to == ROUTER:
            n.unreachable(ROUTER, source, from_port, port, data)

    def datagram(n, source, from_port, to, port, data):
        size = 8 + len(data)
        d = struct.pack(">4H", from_port, port, size, 0) + data
        return d[:6] + struct.pack(">H", checksum(pseudo(source, to, UDP, size) + d) or 0xffff) + data

    def send_udp(n, source, from_port, to, port, data, mac=None):
        if len(data) > 1472:
            n.count["datagrams that were too long"] += 1
            n.log("a datagram of %d bytes to %s is dropped, packets are not cut here" % (len(data), to))
            return
        n.send_ip(source, to, UDP, n.datagram(source, from_port, to, port, data), mac)

    def send_group(n, from_port, to, port, data):
        """From the PC to a multicast group, as its Ethernet address says"""
        mac = bytes([1, 0, 0x5e, socket.inet_aton(to)[1] & 0x7f]) + socket.inet_aton(to)[2:]
        n.send_udp(PC, from_port, to, port, data, mac)

    def unreachable(n, source, to, to_port, port, data):
        """Nobody has this port of `source`. data: what was sent there"""
        d = n.datagram(to, to_port, source, port, data)
        head = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(d), 0, 0x4000, 64, UDP, 0, socket.inet_aton(to), socket.inet_aton(source))
        n.send_ip(source, to, ICMP, n.icmp(b"\3\3", bytes(4) + head[:10] + struct.pack(">H", checksum(head)) + head[12:] + d[:8]))

    def time(n, request, ahead_s):
        now = time.time() + 2208988800 + ahead_s
        stamp = struct.pack(">II", int(now), int(now % 1 * 2 ** 32))
        return bytes([request[0] & 0x38 | 4, 1, 0, 0xec]) + bytes(8) + b"VIRT" + stamp + request[40:48] + stamp + stamp

    def dns(n, query):
        at, parts = 12, []
        while query[at]:
            parts.append(query[at + 1:at + 1 + query[at]].decode("latin1"))
            at += 1 + query[at]
        name, question = ".".join(parts).lower(), query[12:at + 5]
        ip = NAMES.get(name)
        found = ip and question[-4:] == b"\0\1\0\1"
        return (query[:2] + struct.pack(">HHHHH", 0x8180 if ip else 0x8183, 1, bool(found), 0, 0) + question
                + (b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4" + socket.inet_aton(ip) if found else b""))

    def dhcp(n, d, mac):
        if len(d) < 241 or d[0] != 1 or d[236:240] != b"\x63\x82\x53\x63":
            raise Bad("DHCP")
        options, at = {}, 240
        while d[at] != 255:
            if d[at]:
                options[d[at]] = d[at + 2:at + 2 + d[at + 1]]
                at += 1 + d[at + 1]
            at += 1
        kind, board = options[53][0], d[28:34]
        wanted = socket.inet_ntoa(options.get(50) or d[12:16])
        if board not in n.leases:
            n.leases[board] = PREFIX + str(FIRST_BOARD + len(n.leases))
        ip = n.leases[board]
        if kind == 1:
            answer = 2
        elif kind == 3 and options.get(54, socket.inet_aton(ROUTER)) != socket.inet_aton(ROUTER):
            return  # it takes another server
        elif kind == 3:
            answer = 5 if wanted == ip else 6
        else:
            return
        n.count["leases"] += answer == 5
        content = bytes([53, 1, answer, 54, 4]) + socket.inet_aton(ROUTER)
        if answer != 6:
            content += bytes([1, 4]) + socket.inet_aton(MASK) + bytes([3, 4]) + socket.inet_aton(ROUTER) \
                + bytes([6, 4]) + socket.inet_aton(ROUTER) + bytes([42, 4]) + socket.inet_aton(CLOCK) \
                + bytes([51, 4]) + struct.pack(">I", n.lease_s)
        if answer == 5:
            n.macs[ip] = board
            n.log("%s has the address %s" % (board.hex(":"), ip))
        reply = (bytes([2, 1, 6, 0]) + d[4:8] + bytes(2) + d[10:12] + (d[12:16] if answer == 5 else bytes(4))
                 + socket.inet_aton("0.0.0.0" if answer == 6 else ip) + socket.inet_aton(ROUTER) + d[24:44] + bytes(192)
                 + d[236:240] + content + b"\xff")
        known = answer == 5 and d[12:16] != bytes(4)  # it has the address already and renews it
        to_all = answer == 6 or not known
        n.send_udp(ROUTER, 67, EVERYBODY if to_all else ip, 68, reply.ljust(300, b"\0"), ALL if to_all else board)


# ---- The way to the sockets of the real PC ----------------------------------------------------------------------

def build(folder):
    """The library of gateway.c. A process that has more than one network needs a copy for each"""
    sdk = os.environ.get("PICO_SDK_PATH")
    if not sdk:
        raise SystemExit("PICO_SDK_PATH is not set, lwIP is in there")
    lwip, library = pathlib.Path(sdk, "lib/lwip/src"), os.path.join(folder, "gateway.so")
    subprocess.run(["cc", "-std=gnu11", "-g", "-O1", "-shared", "-fPIC", "-Wall", "-Wno-address", "-Wno-macro-redefined", "-Wl,-w", f"-I{ROOT / 'tests/virtual'}",
                    f"-I{ROOT / 'firmware/lwip'}", f"-I{lwip / 'include'}", ROOT / "tests/virtual/gateway.c",
                    *(lwip / f"core/{f}.c" for f in ("init", "def", "inet_chksum", "ip", "mem", "memp", "netif", "pbuf", "tcp",
                                                     "tcp_in", "tcp_out", "timeouts", "ipv4/ip4", "ipv4/ip4_addr")),
                    "-o", library], check=True)
    return library


def set_option(s, *option):
    try:
        s.setsockopt(*option)
    except OSError as e:
        if e.errno != errno.EINVAL:  # a Mac says that if the program has closed its side already. Then it does not matter
            raise


class Flow:
    """A TCP connection: a socket of the real PC, and a connection of lwIP with the board"""

    def __init__(f, gateway, s, board, pc_port):
        f.g, f.s, f.board, f.pc_port = gateway, s, board, pc_port  # board: its address and port
        f.source = None               # where sources has it, if the board has begun it
        f.id, f.answer = None, None
        f.data = bytearray()          # for the PC
        f.room = None                 # so much of it may go on, if its program wants a small window
        f.board_ended = f.pc_ended = f.ends_told = f.reads = f.writes = f.over = False

    def begin(f, id):
        f.id = id
        f.g.flows[id] = f
        f.read_more()

    def leave(f):
        """lwIP does what is left alone"""
        if f.id is not None:
            del f.g.flows[f.id]
            f.id = None

    # ---- from the board

    def got(f, data):
        f.data += data
        f.write()

    def write(f):
        try:
            while f.data and f.room != 0:
                n = f.s.send(f.data[:f.room])
                del f.data[:n]
                if f.room is not None:
                    f.room -= n
                if f.id is not None:
                    f.g.library.gateway_read(f.id, n)
        except BlockingIOError:
            if not f.writes:
                f.writes = True
                f.g.loop.add_writer(f.s, f.write)
            return
        except OSError as e:
            f.pc_failed(e)
            return
        f.stop_writing()
        if f.board_ended and not f.ends_told and not f.data:
            f.ends_told = True
            try:
                f.s.shutdown(socket.SHUT_WR)
            except OSError as e:
                f.pc_failed(e)
                return
        f.finish()
        if f.pc_ended and not f.over:  # is anybody there who reads this?
            for wait in 0.002, 0.05:
                f.g.loop.call_later(wait, f.check)

    def check(f):
        if not f.over and (e := f.s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)):
            f.pc_failed(OSError(e, os.strerror(e)))

    def stop_writing(f):
        if f.writes:
            f.writes = False
            f.g.loop.remove_writer(f.s)

    def ended(f):
        f.board_ended = True
        if f.pc_ended:
            f.leave()
        f.write()

    def failed(f, was_reset):
        """The connection with the board has ended"""
        f.leave()
        if f.answer and not f.answer.done():  # it has not begun, so the socket still belongs to who waits for the answer
            f.answer.set_result(errno.ECONNREFUSED if was_reset else errno.EHOSTUNREACH)
        else:
            f.close(True)

    # ---- from the PC

    def read_more(f):
        wanted = not f.over and not f.pc_ended and f.id is not None and f.g.library.gateway_room(f.id) > 0
        if wanted and not f.reads:
            f.g.loop.add_reader(f.s, f.read)
        elif f.reads and not wanted:
            f.g.loop.remove_reader(f.s)
        f.reads = wanted

    def read(f):
        room = min(f.g.library.gateway_room(f.id), 65535)
        try:
            data = f.s.recv(room) if room else None
        except BlockingIOError:
            return
        except OSError as e:
            f.pc_failed(e)
            return
        if data:
            assert f.g.library.gateway_write(f.id, data, len(data)), "memory of lwIP"
        elif data is not None:
            f.pc_ended = True
            f.end()
        f.read_more()
        f.g.work()

    def end(f):
        if f.id is not None and not f.g.library.gateway_end(f.id):
            f.g.loop.call_later(0.01, f.end)  # no memory for it right now
            return
        if f.board_ended:
            f.leave()
        f.finish()

    def pc_failed(f, e):
        if f.id is not None:
            f.g.library.gateway_abort(f.id)
        f.close(False)
        f.g.work()

    # ---- both

    def finish(f):
        if f.board_ended and f.pc_ended and not f.data:
            f.close(False)

    def close(f, reset):
        if f.over:
            return
        f.over = True
        f.leave()
        f.stop_writing()
        f.read_more()
        if reset:
            set_option(f.s, socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        if f.source:
            del f.g.sources[f.source]
        f.s.close()


class Datagrams:
    """A UDP socket of the real PC that stands for a port of a board, for one port of the PC"""

    def __init__(d, gateway, ip, port, pc_port):
        d.g, d.ip, d.port, d.pc_port = gateway, ip, port, pc_port
        d.last, d.group = b"", False
        d.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        d.s.setblocking(False)
        d.s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        d.s.bind((LOOPBACK, 0))
        d.s.connect((LOOPBACK, d.g.real("udp", pc_port)))
        d.real_port = d.s.getsockname()[1]
        d.g.sources["udp", d.real_port] = ip, port
        d.g.loop.add_reader(d.s, d.read)

    def close(d):
        del d.g.sources["udp", d.real_port]
        d.g.loop.remove_reader(d.s)
        d.s.close()

    def send(d, data, group):
        d.last, d.group = data, group
        try:
            d.s.send(data)
        except ConnectionRefusedError:  # it is about the one before
            d.refused()
            d.s.send(data)
        except OSError as e:
            if e.errno != errno.ENOBUFS:
                raise
            d.g.n.count["datagrams the PC had no room for"] += 1

    def read(d):
        for _ in range(32):
            try:
                d.g.n.send_udp(PC, d.pc_port, d.ip, d.port, d.s.recv(65536))
            except BlockingIOError:
                return
            except ConnectionRefusedError:
                d.refused()

    def refused(d):
        if not d.group:
            d.g.n.unreachable(PC, d.ip, d.port, d.pc_port, d.last)


class Gateway:
    """A port of 192.0.2.2 is the same port of 127.0.0.1, in TCP and UDP. bound: those that have another one, {(kind, port): real port}.
    sources: the address of the board behind a socket of the gateway, {(kind, its port): (ip, port)}"""
    ACCEPTED, CONNECTED, DATA, SENT, ENDED, FAILED = range(6)

    def __init__(g, network):
        g.n, g.loop, g.log = network, network.loop, network.log
        g.flows, g.asked, g.tasks, g.listens, g.bound, g.sources, g.events = {}, {}, set(), set(), {}, {}, []
        g.windows = {}  # {port of the PC: bytes}, see windows in sockets.py
        g.datagrams = collections.OrderedDict()  # {(ip, port, port of the PC): Datagrams}

    def start(g, library):
        g.library = library = ctypes.CDLL(library)
        g.out = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint32)(g.packet_out)
        g.event = ctypes.CFUNCTYPE(None, ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32)(
            lambda kind, i, at, n: g.events.append((kind, i, ctypes.string_at(at, n) if at else n)))
        for name in "gateway_listen", "gateway_write", "gateway_end":
            getattr(library, name).restype = ctypes.c_bool
        library.gateway_start(number(PC), number(MASK), g.n.random.getrandbits(32), g.out, g.event)
        g.round()

    def now(g):
        return int(time.monotonic() * 1000) & 0xffffffff

    def round(g):
        g.library.gateway_round(g.now())
        g.work()
        g.timer = g.loop.call_later(0.02, g.round)

    def close(g):
        g.timer.cancel()
        for task in g.tasks:
            task.cancel()
        for f in list(g.flows.values()):
            f.close(True)
        for d in g.datagrams.values():
            d.close()

    def packet_out(g, at, n):
        packet = ctypes.string_at(at, n)
        # not now: lwIP is not ready to get the answer yet
        g.loop.call_soon(g.n.send_packet, PC, socket.inet_ntoa(packet[16:20]), packet)

    def real(g, kind, port):
        return g.bound.get((kind, port), port)

    # ---- TCP

    def tcp(g, source, packet, segment):
        from_port, port = struct.unpack_from(">HH", segment)
        flags = segment[13]
        if checksum(pseudo(source, PC, TCP, len(segment)) + segment):
            raise Bad("the checksum of TCP")
        board = source, from_port
        if flags & (SYN | ACKED | RST) == SYN and (*board, port) not in g.known():
            if (*board, port) not in g.asked:
                g.asked[*board, port] = None
                g.tasks.add(task := g.loop.create_task(g.ask_pc(board, port, packet, segment)))
                task.add_done_callback(g.asked_pc)
            return
        g.library.gateway_input(packet, len(packet), g.now())
        g.work()

    def known(g):
        return {(*f.board, f.pc_port) for f in g.flows.values()}

    def asked_pc(g, task):
        g.tasks.discard(task)
        if not task.cancelled() and (e := task.exception()):
            raise e

    def stop_listening(g, port):
        """If nobody asks for this port any more: lwIP has room for 1000 of them"""
        if not any(asked[2] == port for asked in g.asked):
            g.library.gateway_listen_no_more(port)
            g.listens.discard(port)

    async def ask_pc(g, board, port, packet, segment):
        """Is there somebody at this port? Only then the board gets an answer"""
        s = socket.socket()
        s.setblocking(False)
        s.bind((LOOPBACK, 0))
        source = "tcp", s.getsockname()[1]
        g.sources[source] = board  # first: the program may ask as soon as it has the connection
        try:
            await g.loop.sock_connect(s, (LOOPBACK, g.real("tcp", port)))
        except OSError as e:
            s.close()
            del g.sources[source]
            del g.asked[*board, port]
            if e.errno == errno.ECONNREFUSED:
                sequence, = struct.unpack_from(">I", segment, 4)
                size = len(segment) - (segment[12] >> 4) * 4 + 1
                g.send_segment(board, port, 0, sequence + size & 0xffffffff, RST | ACKED)
            return
        g.prepare(s)
        f = Flow(g, s, board, port)
        f.source, f.room = source, g.windows.get(port)
        g.asked[*board, port] = f
        if port not in g.listens:
            assert g.library.gateway_listen(port), "port %d" % port
            g.listens.add(port)
        g.library.gateway_begins(number(board[0]), board[1], port)
        g.library.gateway_input(packet, len(packet), g.now())
        g.work()
        await asyncio.sleep(30)
        if g.asked.get((*board, port)) is f:  # the board did not go on
            del g.asked[*board, port]
            g.stop_listening(port)
            f.close(True)

    def send_segment(g, board, port, sequence, acknowledged, flags):
        ip, to_port = board
        t = struct.pack(">HHIIBBHHH", port, to_port, sequence, acknowledged, 0x50, flags, 0, 0, 0)
        t = t[:16] + struct.pack(">H", checksum(pseudo(PC, ip, TCP, len(t)) + t)) + t[18:]
        g.n.send_ip(PC, ip, TCP, t)

    def prepare(g, s):
        """Little is kept here, so that a side that does not read stops the other one. A Mac forgets it if it is not connected yet"""
        set_option(s, socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        set_option(s, socket.SOL_SOCKET, socket.SO_SNDBUF, 16384)
        set_option(s, socket.SOL_SOCKET, socket.SO_RCVBUF, 32768)

    async def connect(g, s, board):
        """For a socket that a program of the PC has opened to the gateway. Returns an errno, 0 = connected. After it go()"""
        f = Flow(g, s, board, s.getpeername()[1])
        g.prepare(s)
        f.answer = g.loop.create_future()
        id = g.library.gateway_connect(number(board[0]), f.pc_port, board[1], g.now())
        if id < 0:
            return errno.EADDRNOTAVAIL
        f.id = id
        g.flows[id] = f
        g.work()
        return await f.answer

    def window(g, port, size):
        """Of connections that the board will begin to this port"""
        g.windows[port] = size

    def was_read(g, board, size):
        """A program has read so much of a connection with a small window"""
        for f in g.flows.values():
            if f.board == board and f.room is not None:
                f.room += size
                f.write()
                break
        g.work()

    def go(g, s):
        next(f for f in g.flows.values() if f.s is s).read_more()

    def work(g):
        """What lwIP has told"""
        while g.events:
            kind, i, data = g.events.pop(0)
            if kind == g.ACCEPTED:
                ip, from_port, port = struct.unpack("<4sII", data)
                f = g.asked.pop((socket.inet_ntoa(ip), from_port, port), None)
                if f:
                    f.begin(i)
                else:  # the PC has given up already
                    g.library.gateway_abort(i)
                if port in g.listens:
                    g.stop_listening(port)
                continue
            f = g.flows.get(i)
            if not f:
                continue
            if kind == g.CONNECTED:
                f.answer.set_result(0)
            elif kind == g.DATA:
                f.got(data)
            elif kind == g.SENT:
                f.read_more()
            elif kind == g.ENDED:
                f.ended()
            elif kind == g.FAILED:
                f.failed(bool(data))

    # ---- UDP

    def datagram_flow(g, ip, port, pc_port):
        key = ip, port, pc_port
        if key not in g.datagrams:
            if len(g.datagrams) >= FLOWS:
                g.datagrams.popitem(last=False)[1].close()
            g.datagrams[key] = Datagrams(g, *key)
        g.datagrams.move_to_end(key)
        return g.datagrams[key]

    def udp(g, ip, port, pc_port, data, group):
        g.datagram_flow(ip, port, pc_port).send(data, group)

    def forget_datagrams(g, port):
        for key in [k for k in g.datagrams if k[2] == port]:
            g.datagrams.pop(key).close()

    def bind(g, kind, port, real):
        if (kind, port) in g.bound:
            return False
        g.bound[kind, port] = real
        g.forget_datagrams(port)
        return True

    def unbind(g, kind, port):
        del g.bound[kind, port]
        g.forget_datagrams(port)
