"""A simulated air for the link layer of firmware/bt, and the host of each controller on it. See tests/blectl_native.py.

Each controller is the compiled C code in a thread of its own. Only one thread runs at a time; time stands still while it
runs and goes on when all wait. The radio is the one that firmware/bt/radio.h describes: it sends packets of two slots,
and answers a good packet 150 us after its end."""

import ctypes, os, pathlib, shutil, struct, subprocess, tempfile, threading
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
SOURCES = [ROOT / "firmware/bt" / f for f in ("ll.c", "pdu.c", "ccm.c", "hci.c")] + [ROOT / "tests/blectl/air.c"]
RING = 0x1000
IFS = 150


class Heard(ctypes.Structure):
    _fields_ = [("start", ctypes.c_uint32), ("header", ctypes.c_uint8), ("bytes", ctypes.c_uint8), ("dbm", ctypes.c_int8),
                ("data", ctypes.c_uint8 * 255)]


U32, PTR = ctypes.c_uint32, ctypes.c_void_p
KINDS = dict(now=(U32,), wait=(None, U32), tune=(None, U32, U32, U32), fresh=(None,), slot=(None, U32, U32, PTR),
             send=(None, ctypes.c_int), listen=(None, ctypes.c_int), hear=(ctypes.c_int, U32, ctypes.POINTER(Heard)),
             sent=(ctypes.c_int, U32), stop=(None,), aes=(None, PTR, PTR, PTR), random=(U32,), idle=(None, U32))


class Air(ctypes.Structure):
    _fields_ = [(name, ctypes.CFUNCTYPE(*kind)) for name, kind in KINDS.items()]


def aes(key, block):
    return Cipher(algorithms.AES(key), modes.ECB()).encryptor().update(block)


def build(folder):
    """The shared library with the link layer"""
    out = pathlib.Path(folder) / "blectl.so"
    subprocess.check_call([os.environ.get("CC", "cc"), "-std=gnu11", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
                           "-o", out, *SOURCES])
    return out


def load(library, air):
    """A copy of the library with variables of its own"""
    copy = tempfile.NamedTemporaryFile(suffix=".so", dir=pathlib.Path(library).parent, delete=False)
    copy.close()
    shutil.copy(library, copy.name)
    lib = ctypes.CDLL(copy.name)
    lib.air_set(ctypes.byref(air))
    return lib


class Packet:
    """One transmission"""

    def __init__(s, node, start, header, data):
        s.node, s.channel, s.access, s.crc = node, node.channel, node.access, node.crc
        s.start, s.end, s.header, s.data = start, start + 8 * (10 + len(data)), header, data

    def __repr__(s):
        return f"{s.start} {s.node.name} ch{s.channel} {s.header:02x} {s.data.hex()}"


class Party:
    ready = None  # while it waits: a function that says whether it can go on
    deadline = None


class World:
    def __init__(s, start=0xFFF00000):  # the clock of the controllers wraps soon after
        s.now = start
        s.turn = threading.Condition()
        s.driver = Party()
        s.parties = [s.driver]
        s.current = s.driver
        s.flying = []
        s.tamper = None  # (packet, receiver) -> None = lost, or (header, data)
        s.log = []       # all packets

    def pause(s, me, ready, deadline=None):
        """`me` waits until ready() says yes; the others run and the time goes on meanwhile"""
        with s.turn:
            me.ready, me.deadline = ready, deadline
            s.current = None
            s.dispatch()
            while s.current is not me:
                s.turn.wait()
            me.ready = None

    def dispatch(s):
        while True:
            for p in s.parties:
                if p.ready and p.ready():
                    s.current = p
                    s.turn.notify_all()
                    return
            times = [p.deadline for p in s.parties if p.ready and p.deadline is not None]
            times += [t.end for t in s.flying] + [n.answer_at for n in s.parties[1:] if n.answer_at is not None]
            times = [t for t in times if t > s.now]
            assert times, "everybody waits for ever"
            s.now = min(times)
            s.air()

    def air(s):
        for t in [t for t in s.flying if t.end == s.now]:
            s.flying.remove(t)
            n = t.node
            n.sending, n.was_sent, n.on, n.on_since = None, True, True, s.now
            for r in s.parties[1:]:
                if r is n or not r.on or r.on_since > t.start or r.sending or (r.channel, r.access, r.crc) != (t.channel, t.access, t.crc):
                    continue
                got = s.tamper(t, r) if s.tamper else (t.header, t.data)
                if got is None:
                    continue
                r.heard = (t.start, *got)
                if r.channel < 37:
                    r.next_slot, r.acknowledge = got[0] >> 2 & 1, 1 - (got[0] >> 3 & 1)
                if r.answers:
                    r.answer_at = s.now + IFS
        for n in s.parties[1:]:
            if n.answer_at == s.now:
                n.answer_at = None
                if n.on and n.answers:
                    n.transmit()

    def sleep(s, us):
        end = s.now + us
        s.pause(s.driver, lambda: s.now >= end, end)

    def until(s, done, us=2000000, step=500):
        """Lets the time go on until done() says yes. False: it did not within `us`"""
        end = s.now + us
        while not done():
            if s.now >= end:
                return False
            s.sleep(step)
        return True


class Node(Party):
    """A controller on the air and its host"""

    def __init__(s, world, library, name, address, seed=1):
        s.world, s.name, s.address = world, name, bytes.fromhex(address.replace(":", ""))[::-1]
        s.channel = s.access = s.crc = 0
        s.on, s.on_since, s.answers, s.sending, s.was_sent, s.answer_at, s.heard = False, 0, False, None, False, None, None
        s.slots = [(1, b""), (9, b"")]
        s.next_slot = s.acknowledge = 1  # the hardware remembers them from the time before: radio_fresh() has to come
        s.rung = False
        s.random_state = seed
        s.events, s.data = [], []
        s.rings = ctypes.create_string_buffer(2 * RING + 16)
        s.air = Air(*[kind(getattr(s, "r_" + name)) for name, kind in Air._fields_])
        s.lib = load(library, s.air)
        world.parties.append(s)
        s.ready = lambda: True
        threading.Thread(target=s.run, daemon=True).start()

    def run(s):
        with s.world.turn:
            while s.world.current is not s:
                s.world.turn.wait()
            s.ready = None
        s.lib.air_run(s.rings, s.address)

    def time(s, until):  # of the controller's clock, which wraps
        return s.world.now + ((until - s.world.now + 0x80000000) % (1 << 32)) - 0x80000000

    # ---- The radio, called by the C code

    def r_now(s):
        return s.world.now & 0xFFFFFFFF

    def r_wait(s, until):
        until = s.time(until)
        s.world.pause(s, lambda: s.world.now >= until, until)

    def r_idle(s, until):
        until = s.time(until)
        s.world.pause(s, lambda: s.rung or s.world.now >= until, until)
        s.rung = False

    def r_tune(s, channel, access, crc):
        s.channel, s.access, s.crc = channel, access, crc

    def r_fresh(s):
        s.next_slot = s.acknowledge = 0

    def r_slot(s, slot, header, data):
        s.slots[slot] = (header & 0xFF, ctypes.string_at(data, header >> 8) if header >> 8 else b"")

    def transmit(s):
        header, data = s.slots[s.next_slot if s.channel < 37 else 0]
        if s.channel < 37:
            header = header & ~0x0C | s.acknowledge << 2 | s.next_slot << 3
        s.sending = Packet(s, s.world.now, header, data)
        s.on = s.was_sent = False
        s.world.flying.append(s.sending)
        s.world.log.append(s.sending)

    def r_send(s, answers):
        assert not s.sending, "sent while sending"
        s.answers, s.heard, s.answer_at = bool(answers), None, None
        s.transmit()

    def r_listen(s, answers):
        s.on, s.on_since, s.answers, s.heard, s.answer_at, s.was_sent = True, s.world.now, bool(answers), None, None, False

    def r_hear(s, until, to):
        until = s.time(until)
        coming = lambda: any(t.start <= until and t.node is not s and (t.channel, t.access) == (s.channel, s.access) for t in s.world.flying)
        s.world.pause(s, lambda: s.heard is not None or (s.world.now >= until and not coming()), until)
        if s.heard is None:
            return 0
        start, header, data = s.heard
        s.heard = None
        to[0].start, to[0].header, to[0].bytes, to[0].dbm = start & 0xFFFFFFFF, header, len(data), -50
        ctypes.memmove(to[0].data, data, len(data))
        return 1

    def r_sent(s, until):
        until = s.time(until)
        s.world.pause(s, lambda: s.was_sent or s.world.now >= until, until)
        sent, s.was_sent = s.was_sent, False
        return int(sent)

    def r_stop(s):
        if s.sending:
            s.world.flying.remove(s.sending)
        s.on, s.sending, s.answer_at, s.was_sent = False, None, None, False

    def r_aes(s, key, block, to):
        ctypes.memmove(to, aes(ctypes.string_at(key, 16), ctypes.string_at(block, 16)), 16)

    def r_random(s):
        s.random_state = (s.random_state * 6364136223846793005 + 1442695040888963407) % (1 << 64)
        return s.random_state >> 32

    # ---- The host, called by the test

    def index(s, i, value=None):
        if value is None:
            return struct.unpack_from("<I", s.rings, 2 * RING + 4 * i)[0]
        struct.pack_into("<I", s.rings, 2 * RING + 4 * i, value)

    def down(s, kind, packet):
        at, whole = s.index(0), struct.pack("<I", len(packet) | kind << 24) + packet + bytes(-len(packet) % 4)
        assert (s.index(1) - at - 4) % RING >= len(whole), "the controller does not take its packets"
        for i, x in enumerate(whole):
            s.rings[(at + i) % RING] = x
        s.index(0, (at + len(whole)) % RING)
        s.rung = True

    def up(s):
        """Takes what the controller has sent: events into s.events as (code, data), data into s.data as (first, data)"""
        ring = s.rings.raw[RING : 2 * RING] * 2
        out = s.index(3)
        while out != s.index(2):
            size = struct.unpack_from("<I", ring, out)[0] & 0xFFFFFF
            kind, packet = ring[out + 3], ring[out + 4 : out + 4 + size]
            out = (out + 4 + (size + 3) // 4 * 4) % RING
            if kind == 4:
                assert packet[1] == len(packet) - 2, packet.hex()
                s.events.append((packet[0], packet[2:]))
            else:
                assert kind == 2 and struct.unpack_from("<H", packet, 2)[0] == len(packet) - 4, packet.hex()
                s.data.append((packet[1] >> 4 == 2, packet[4:]))
        s.index(3, out)
        s.rung = True  # there is room again

    def event(s, code, sub=None, us=2000000):
        """Waits for an event of this kind and returns its data, None if it does not come"""
        def find():
            s.up()
            for i, (c, d) in enumerate(s.events):
                if c == code and (sub is None or d[0] == sub):
                    del s.events[i]
                    find.data = d
                    return True
        find.data = None
        s.world.until(find, us)
        return find.data

    def command(s, code, parameters=b""):
        """Sends a command and returns what it gives: the bytes after the command complete, or the code of its status"""
        s.down(1, struct.pack("<HB", code, len(parameters)) + parameters)
        def find():
            s.up()
            for i, (c, d) in enumerate(s.events):
                if c == 0x0E and struct.unpack_from("<H", d, 1)[0] == code:
                    find.result = d[3:]
                elif c == 0x0F and struct.unpack_from("<H", d, 2)[0] == code:
                    find.result = d[0]
                else:
                    continue
                del s.events[i]
                return True
        assert s.world.until(find, 100000), f"no answer to the command {code:04x}"
        return find.result

    def send(s, data, first=True, handle=0x40):
        s.down(2, struct.pack("<HH", handle | (0x2000 if first else 0x1000), len(data)) + data)
