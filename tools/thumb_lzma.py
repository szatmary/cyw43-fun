"""LZMA with contexts that fit Thumb code, as firmware/base/unpack.c reads it. tools/pack.py uses it.

The encoder of liblzma chooses what to copy from where. Its choices are read from its stream and coded again: a byte and
the flags around it get their chances from what the byte is part of, the low or high byte of the first or second halfword
of an instruction, where LZMA only knows the address. The end mark of liblzma is left out, the unpacker knows the length.
Slow, some seconds for the Wi-Fi firmware: it is Python for each bit."""

LITERAL, MATCH, REP = 0, 1, 2  # choices: (LITERAL, byte), (MATCH, length, distance - 1), (REP, which of the last 4, length)
HALF, STATES, SETS = 1024, 12, 4


class Lzma:
    """The contexts of LZMA with lc, lp and pb of 1, which tools/pack.py asks liblzma for"""

    def start(self):
        self.at = self.before = 0

    def literal(self):
        return (self.at & 1) << 1 | self.before >> 7

    def place(self):
        return self.at & 1

    def put(self, byte):
        self.at, self.before = self.at + 1, byte


class Kinds:
    """Bit 0: the high byte of a halfword. Bit 1: the second halfword of an instruction of 32 bits; every halfword from
    0xe800 on begins one. Data is taken for code, too"""

    def start(self):
        self.kind = 0

    def literal(self):
        return self.kind

    place = literal

    def put(self, byte):
        self.kind = self.kind | 1 if not self.kind & 1 else 2 if self.kind == 1 and byte >= 0xE8 else 0


class Reader:
    """The range decoder of LZMA. bit(): one bit with the chance p[i] / 2048 for 0, which learns from it"""

    def __init__(self, packed):
        self.packed, self.at, self.range, self.code = packed, 5, 0xFFFFFFFF, int.from_bytes(packed[1:5], "big")

    def refill(self):
        if self.range < 1 << 24:
            self.range <<= 8
            self.code = self.code << 8 | (self.packed[self.at] if self.at < len(self.packed) else 0)
            self.at += 1

    def bit(self, p, i, want):
        v = p[i]
        bound = (self.range >> 11) * v
        one = self.code >= bound
        if one:
            self.range -= bound
            self.code -= bound
            p[i] = v - (v >> 5)
        else:
            self.range = bound
            p[i] = v + ((2048 - v) >> 5)
        self.refill()
        return int(one)

    def direct(self, bits, want):
        value = 0
        for _ in range(bits):
            self.range >>= 1
            one = self.code >= self.range
            if one:
                self.code -= self.range
            value = value << 1 | one
            self.refill()
        return value


class Writer:
    """The range encoder of LZMA: codes the bits it is given"""

    def __init__(self):
        self.low, self.range, self.cache, self.waiting, self.out = 0, 0xFFFFFFFF, 0, 1, bytearray()

    def shift(self):
        if self.low < 0xFF000000 or self.low >> 32:
            carry = self.low >> 32
            self.out.append((self.cache + carry) & 0xFF)
            self.out += bytes([(0xFF + carry) & 0xFF]) * (self.waiting - 1)
            self.waiting, self.cache = 0, self.low >> 24 & 0xFF
        self.waiting += 1
        self.low = (self.low & 0xFFFFFF) << 8

    def narrow(self):
        while self.range < 1 << 24:
            self.range <<= 8
            self.shift()

    def bit(self, p, i, want):
        v = p[i]
        bound = (self.range >> 11) * v
        if want:
            self.low += bound
            self.range -= bound
            p[i] = v - (v >> 5)
        else:
            self.range = bound
            p[i] = v + ((2048 - v) >> 5)
        self.narrow()
        return want

    def direct(self, bits, want):
        for k in range(bits - 1, -1, -1):
            self.range >>= 1
            if want >> k & 1:
                self.low += self.range
            self.narrow()
        return want

    def end(self):
        for _ in range(5):
            self.shift()
        return bytes(self.out)


def tree(io, p, base, bits, want):
    m = 1
    for k in range(bits - 1, -1, -1):
        m = m << 1 | io.bit(p, base + m, want >> k & 1)
    return m - (1 << bits)


def reverse_tree(io, p, base, bits, want):
    m, value = 1, 0
    for k in range(bits):
        b = io.bit(p, base + m, want >> k & 1)
        m = m << 1 | b
        value |= b << k
    return value


def walk(io, size, model, choices):
    """Codes `size` bytes through io. choices: what a Writer codes; a Reader finds them itself and gets an endless row of
    anything. -> (the choices, the bytes)"""
    places = 4
    p_match, p_long = [HALF] * (STATES * places), [HALF] * (STATES * places)
    p_rep = [[HALF] * STATES for _ in range(4)]  # is it a repeat, not the last distance, not the one before, ...
    p_slot, p_special, p_align, p_literal = [HALF] * (4 * 64), [HALF] * 128, [HALF] * 16, [HALF] * (SETS * 0x300)
    p_length = [dict(choice=[HALF] * 2, low=[HALF] * (places * 8), mid=[HALF] * (places * 8), high=[HALF] * 256) for _ in range(2)]
    out, found, state, last, choices = bytearray(), [], 0, [0, 0, 0, 0], iter(choices)
    model.start()

    def length(p, place, want):
        if not io.bit(p["choice"], 0, want >= 8):
            return tree(io, p["low"], place * 8, 3, want)
        if not io.bit(p["choice"], 1, want >= 16):
            return 8 + tree(io, p["mid"], place * 8, 3, want - 8)
        return 16 + tree(io, p["high"], 0, 8, want - 16)

    while len(out) < size:
        c = next(choices)
        place = model.place()
        if not io.bit(p_match, state * places + place, c[0] != LITERAL):
            base, want, m = 0x300 * model.literal(), c[1] if c[0] == LITERAL else 0, 1
            if state >= 7:  # after a match: the byte at the last distance is a hint, while it is right
                hint = out[len(out) - last[0] - 1]
                while m < 0x100:
                    h = hint >> 7 & 1
                    hint = hint << 1 & 0xFF
                    b = io.bit(p_literal, base + ((1 + h) << 8) + m, want >> 7 & 1)
                    want = want << 1 & 0xFF
                    m = m << 1 | b
                    if b != h:
                        break
            while m < 0x100:
                m = m << 1 | io.bit(p_literal, base + m, want >> 7 & 1)
                want = want << 1 & 0xFF
            out.append(m & 0xFF)
            model.put(m & 0xFF)
            found.append((LITERAL, m & 0xFF))
            state = 0 if state < 4 else state - 3 if state < 10 else state - 6
            continue
        if io.bit(p_rep[0], state, c[0] == REP):
            which, n, one = (c[1], c[2], False) if c[0] == REP else (0, 2, False)
            if not io.bit(p_rep[1], state, which != 0):
                which = 0
                one = not io.bit(p_long, state * places + place, n != 1)  # one byte from the last distance
            elif not io.bit(p_rep[2], state, which != 1):
                which = 1
            else:
                which = 2 + io.bit(p_rep[3], state, which != 2)
            last.insert(0, last.pop(which))
            n = 1 if one else 2 + length(p_length[1], place, n - 2)
            state = (9 if one else 8) if state < 7 else 11
            found.append((REP, which, n))
        else:
            n, d = (c[1], c[2]) if c[0] == MATCH else (2, 0)
            n = 2 + length(p_length[0], place, n - 2)
            high = d.bit_length() - 1
            slot = tree(io, p_slot, min(n - 2, 3) * 64, 6, d if d < 4 else 2 * high + (d >> (high - 1) & 1))
            got = slot
            if slot >= 4:
                bits = (slot >> 1) - 1
                got = (2 | slot & 1) << bits
                rest = d - got
                if slot < 14:
                    got += reverse_tree(io, p_special, got - slot, bits, rest)
                else:
                    got += io.direct(bits - 4, rest >> 4) << 4
                    got += reverse_tree(io, p_align, 0, 4, rest & 15)
            last = [got, *last[:3]]
            state = 7 if state < 7 else 10
            found.append((MATCH, n, got))
        if last[0] >= len(out) or n > size - len(out):
            raise ValueError("thumb_lzma.py: the stream copies from outside of the image")
        for _ in range(n):
            out.append(out[len(out) - last[0] - 1])
            model.put(out[-1])
    return found, bytes(out)


def nothing():
    while True:
        yield (LITERAL, 0)


def recode(stream, size):
    """stream: `size` bytes packed by liblzma as raw LZMA1 with lc, lp and pb of 1 -> the same choices for Kinds"""
    choices, plain = walk(Reader(stream), size, Lzma(), nothing())
    io = Writer()
    walk(io, size, Kinds(), choices)
    return io.end()


def unpack(packed, size):
    return walk(Reader(packed), size, Kinds(), nothing())[1]
