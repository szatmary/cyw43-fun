"""The air between virtual boards and their access point, in the format of air.h, and the trouble on it."""
import collections, errno, os, random, socket, struct, time
from dataclasses import dataclass, field, fields

MAGIC, TUNE, FRAME, ANSWER = 0x31524941, 1, 2, 3
HEADER = struct.Struct("<IBBbBQIHBB6s")  # air_t
BUFFER, MOST = 1 << 20, 1552
FAULTS = {"cut": 1, "damaged": 2, "no_dma": 3, "shifted": 4, "headless": 5, "shrinks": 6}  # of air_t
AGAIN, HIDDEN, TRIES, DBM, MBIT, MBIT_SLOW = 8, 0x40, 7, -40, 24, 6
RTS, CTS, PROBE, STRANGER = 0xb4, 0xc4, 0x40, bytes.fromhex("020000000099")
NUMBER_END = 32  # of the packet number in a frame
KINDS = {0x00: "asks to join", 0x20: "asks to join, from another", 0x40: "who is there", 0xb0: "authentication", 0xa0: "goodbye",
         0xc0: "goodbye", 0x08: "data", 0x48: "empty"}


@dataclass
class Trouble:
    """In percent, if nothing else is said. Each kind and direction has random numbers of its own, so that the same seed
    makes the same decisions for the same frames, whatever else happens"""
    seed: int = 1
    lost_to: float = 0      # tries to a board that it does not hear
    lost_from: float = 0    # tries of a board that nobody hears
    unheard_to: float = 0   # a board acknowledged, and it was not heard: the frame comes twice
    unheard_from: float = 0  # the same for the frames of a board
    behind: float = 0       # the first try is not heard, and the next frame goes out before the second: then its packet number is old
    no_beacon: float = 0    # beacons that the access point does not send
    slow: float = 0         # tries to a board at 6 Mb/s
    cut: float = 0          # tries to a board whose signal ends somewhere in them
    damaged: float = 0      # tries to a board with a wrong bit
    no_dma: float = 0       # long or encrypted frames that a board acknowledges, and the DMA does not bring them into its RAM
    shifted: float = 0      # the same, and it brings them 4 bytes too far on
    headless: float = 0     # tries to a board whose PLCP header its MAC never announces
    shrinks: float = 0      # the same, and when all is there it counts fewer bytes than before
    no_message_4: float = 0  # the last messages about keys of a station that do not get to the access point, though acknowledged
    numbers_go_on: float = 0  # changes of the keys after which the first frame has the new one and the count of the old one
    forged: float = 0       # before a frame comes a copy of it with a wrong tag
    ahead: float = 0        # the same with a number far ahead: whoever believes it takes every later frame for an old one
    drop: float = 0         # packets between the access point and the network, which nobody sends again
    double: float = 0       # packets there that come twice
    swap: float = 0         # packets there that the next one overtakes
    delay_ms: float = 0     # each packet there
    jitter_ms: float = 0    # at most so much more, by chance. Keeps the order
    late_ms: float = 0      # the access point answers so much later: requests to join, keys
    random: dict = field(default_factory=dict, repr=False)

    def draw(t, kind, who=b""):
        if (kind, who) not in t.random:
            t.random[kind, who] = random.Random("%d %s %s" % (t.seed, kind, who.hex()))
        return t.random[kind, who].random()

    def hits(t, kind, who=b""):
        percent = getattr(t, kind)
        return percent > 0 and t.draw(kind, who) * 100 < percent

    def set(t, name, value):
        kinds = {f.name: f.type for f in fields(t) if f.name != "random"}
        if name not in kinds:
            raise ValueError("no such trouble: %s. There are %s" % (name, ", ".join(kinds)))
        value = kinds[name](value)
        if value < 0 and name != "seed":
            raise ValueError("%s is below 0" % name)
        setattr(t, name, value)
        if name == "seed":
            t.random.clear()


class Board:
    def __init__(b, path):
        b.path, b.address, b.channel = path, bytes(6), 0
        b.messages = collections.deque()  # for its socket
        b.retune()

    def retune(b):
        b.frames = collections.deque()  # for it alone
        b.waits = None                  # number of the frame that has no answer yet
        b.unheard = False               # its answer will not be heard
        b.behind = None                 # the frame that the next one overtakes


@dataclass
class Stranger:
    """Somebody who sends with the address of an access point"""
    address: bytes
    dbm: int


class Waiting:
    """A frame for one board"""

    def __init__(f, point, make):
        f.point, f.make, f.tries, f.frame, f.forged = point, make, 0, None, None

    def prepare(f, forged=None):
        """False = there is no such frame any more. forged: the trouble that makes a copy of it"""
        if f.frame is None:
            f.frame = f.make()
            f.forged = forged if f.frame and f.frame[1] & HIDDEN else None
        return f.frame


class Air:
    """Gives the frames of boards to the access points, which put themselves into `points`. Each has an address, a channel, and a
    strength `dbm` with which the boards hear it"""

    def __init__(a, loop, path, trouble, log):
        a.loop, a.path, a.trouble, a.log = loop, path, trouble, log
        a.boards, a.number, a.points = {}, 0, []
        a.passed = {}  # number of a frame from one board to another: (sender, its number, receiver, will the sender hear the answer)
        a.count = collections.Counter()
        a.s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        for option in socket.SO_RCVBUF, socket.SO_SNDBUF:
            a.s.setsockopt(socket.SOL_SOCKET, option, BUFFER)
        a.s.setblocking(False)
        a.s.bind(path)
        loop.add_reader(a.s, a.receive)

    def close(a):
        a.loop.remove_reader(a.s)
        a.s.close()
        os.unlink(a.path)

    # ---- messages

    def put(a, b, kind, data=b"", number=0, acknowledged=0, fault=0, mbit=MBIT, point=None):
        """point: who sends the frame, None = somebody of whom only the frame tells"""
        us = time.clock_gettime_ns(time.CLOCK_MONOTONIC) // 1000
        b.messages.append(HEADER.pack(MAGIC, kind, b.channel, point.dbm if point else DBM, mbit, us, number, len(data), acknowledged, fault,
                                      point.address if point else STRANGER) + data)
        if len(b.messages) == 1:
            a.flush(b)

    def flush(a, b):
        while b.messages:
            try:
                a.s.sendto(b.messages[0], b.path)
            except BlockingIOError:
                a.loop.call_later(0.001, a.flush, b)
                return
            except (ConnectionRefusedError, FileNotFoundError):
                a.log("board %s has gone" % b.address.hex(":"))
                b.messages.clear()
                a.boards.pop(b.path, None)
                return
            except OSError as e:
                if e.errno != errno.ENOBUFS:  # the socket of the board is full
                    raise
                a.loop.call_later(0.001, a.flush, b)
                return
            b.messages.popleft()

    def receive(a):
        for _ in range(64):  # then something else gets its turn
            try:
                message, path = a.s.recvfrom(4096)
            except BlockingIOError:
                return
            magic, kind, channel, _, mbit, _, number, size, acknowledged, _, address = HEADER.unpack_from(message)
            data = message[HEADER.size:]
            if magic != MAGIC or size != len(data):
                raise ValueError("a message that is not as in air.h, from %s" % path)
            if kind == TUNE:
                a.tuned(path, address, channel)
            elif b := a.boards.get(path):
                if kind == FRAME:
                    a.heard(b, number, data, mbit)
                elif kind == ANSWER and number in a.passed:
                    a.answer_passed(number, acknowledged)
                elif kind == ANSWER and number == b.waits:
                    a.answered(b, acknowledged and not b.unheard)

    def tuned(a, path, address, channel):
        for number in [n for n, (_, _, to, _) in a.passed.items() if to.path == path]:
            a.answer_passed(number, False)
        if not channel:
            a.boards.pop(path, None)
            return
        b = a.boards.setdefault(path, Board(path))
        b.address, b.channel = address, channel
        b.retune()

    # ---- frames

    def pass_on(a, b, to, number, frame, mbit):
        """From one board to another. False = it does not hear it"""
        if not frame[4] & 1 and any(waiting is b for _, _, waiting, _ in a.passed.values()):
            a.count["at the same time"] += 1  # both would wait for each other's answer. On air neither hears the other
            return False
        if to.channel != b.channel or a.trouble.hits("lost_from", b.address) or a.trouble.hits("lost_to", to.address):
            return False
        a.number += 1
        if not frame[4] & 1:
            a.passed[a.number] = b, number, to, not a.trouble.hits("unheard_from", b.address)
        a.put(to, FRAME, frame, a.number, mbit=mbit, point=Stranger(b.address, DBM))
        a.count["between boards"] += 1
        return True

    def answer_passed(a, number, acknowledged):
        b, theirs, _, heard = a.passed.pop(number)
        a.put(b, ANSWER, number=theirs, acknowledged=acknowledged and heard)

    def heard(a, b, number, frame, mbit):
        to = frame[4:10]
        group = to[0] & 1
        for other in list(a.boards.values()):
            if other is not b and (group or to == other.address) and a.pass_on(b, other, number, frame, mbit) and not group:
                return  # it answers
        points = [p for p in a.points if p.hears(frame) and p.channel == b.channel and (frame[0] == PROBE if group else to == p.address)]
        a.count["from boards"] += 1
        a.count["from boards: " + KINDS.get(frame[0], "other")] += 1
        a.count["from boards again"] += bool(frame[1] & AGAIN)
        if frame[0] == CTS:
            a.count["CTS"] += 1
            a.count["CTS, longest us"] = max(a.count["CTS, longest us"], frame[2] | frame[3] << 8)
            return
        taken = bool(points) and not a.trouble.hits("lost_from", b.address)
        if not group:
            a.put(b, ANSWER, number=number, acknowledged=taken and not a.trouble.hits("unheard_from", b.address))
        if taken:
            for p in points:
                p.receive(frame)

    def send(a, point, to, make):
        """make() gives the frame when its turn comes"""
        for b in a.boards.values():
            if b.address == to and b.channel == point.channel:
                b.frames.append(Waiting(point, make))
                a.next(b)
                return
        a.count["for nobody"] += 1

    def send_all(a, point, frame, dbm=None):
        """dbm: as strong as that, if somebody else sends it in the name of the access point"""
        for b in list(a.boards.values()):
            if b.channel == point.channel and not a.trouble.hits("lost_to", b.address):
                a.number += 1
                a.put(b, FRAME, frame, a.number, point=point if dbm is None else Stranger(point.address, dbm))

    def ask(a, b, us, more=0, hidden=0, stranger=0):
        """RTS, also such as no access point sends: with more bytes, as if it were encrypted, from somebody else"""
        a.number += 1
        point = a.points[0]
        sender = STRANGER if stranger else point.address
        a.put(b, FRAME, struct.pack("<BBH", RTS, HIDDEN * hidden, us) + b.address + sender + bytes(more), a.number, point=point)

    def junk(a, b):
        """A packet for a board without encryption, so it is from nobody it knows"""
        a.number += 1
        point = a.points[0]
        sender = point.address
        a.put(b, FRAME, bytes([8, 2, 44, 0]) + b.address + sender + sender + struct.pack("<H", a.number % 4096 << 4) + bytes(40), a.number,
              point=point)

    def next(a, b):
        while b.waits is None and b.frames:
            f = b.frames[0]
            if not f.tries and not b.behind and a.trouble.hits("behind", b.address) and f.prepare():
                f.tries = 1
                b.behind = b.frames.popleft()
                a.count["behind"] += 1
                a.loop.call_later(0.05, a.catch_up, b, f)  # if there is no next one
                continue
            if b.behind and b.behind is not f:
                b.frames.insert(1, b.behind)
                b.behind = None
            if f.tries == TRIES or not f.tries and not f.prepare(next((k for k in ("forged", "ahead") if a.trouble.hits(k, b.address)), None)):
                a.count["given up"] += f.tries == TRIES
                b.frames.popleft()
                continue
            if f.forged:  # somebody else sends it, once
                frame = f.frame[:-1] + bytes([f.frame[-1] ^ 1])
                if f.forged == "ahead":
                    frame = frame[:NUMBER_END - 1] + b"\x7f" + frame[NUMBER_END:]
                a.count[f.forged] += 1
                f.forged = None
            else:
                frame = f.frame if not f.tries else f.frame[:1] + bytes([f.frame[1] | AGAIN]) + f.frame[2:]
                f.tries += 1
                a.count["to boards"] += 1
                a.count["to boards again"] += f.tries > 1
                if a.trouble.hits("lost_to", b.address):
                    continue
            a.number += 1
            b.waits, b.unheard = a.number, not f.tries or a.trouble.hits("unheard_to", b.address)
            a.put(b, FRAME, frame, a.number, fault=next((n for kind, n in FAULTS.items() if a.trouble.hits(kind, b.address)), 0),
                  mbit=MBIT_SLOW if a.trouble.hits("slow", b.address) else MBIT, point=f.point)

    def catch_up(a, b, f):
        if b.behind is f:
            b.behind = None
            b.frames.appendleft(f)
            a.next(b)

    def answered(a, b, acknowledged):
        b.waits = None
        if acknowledged:
            b.frames.popleft()
        a.next(b)
