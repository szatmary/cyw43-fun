"""The unpacker of pico/inflate on the PC, without a board: python tests/deflate_native.py     needs clang or gcc with sanitizers
Known streams, what zlib packs at every level and strategy, every size of the pieces that come in and go out, streams cut off
and damaged at every place, each kind of malformed block, windows that are too small, and random damage compared with zlib.
--long MINUTES goes on with random damage for so long. --fuzz MINUTES runs libFuzzer against zlib instead, with the clang in
$CLANG or of Homebrew, as Apple's has none."""

from pathlib import Path
import os
import random
import struct
import subprocess
import sys
import tempfile
import time
import zlib

ROOT = Path(__file__).resolve().parents[1]
SOURCES = [f"-I{ROOT / 'pico/inflate'}", ROOT / "pico/inflate/inflate.c", ROOT / "tests/deflate/deflate.c"]
FLAGS = ["-std=gnu11", "-g", "-O1", "-fno-sanitize-recover=all", "-Wall", "-Wextra", "-Werror"]
RAW, ZLIB, GZIP = range(3)
WBITS = {RAW: -15, ZLIB: 15, GZIP: 31}
MORE, END, E_HEADER, E_BLOCK, E_CODE, E_DISTANCE, E_WINDOW, E_CHECK = 0, 1, -1, -2, -3, -4, -5, -6
WINDOW = 32768
rnd = random.Random(1)


def case(form, data, window=WINDOW, pieces=0, room=0, seed=1):
    """pieces, room: bytes of input and of room for output in each run, 0 = random"""
    return struct.pack("<6I", form, window, pieces, room, seed, len(data)) + data


def run(cases):
    """-> (result, input used, output) of each"""
    p = subprocess.run([program], input=b"".join(cases), capture_output=True)
    if p.returncode:
        sys.exit(f"deflate: {p.stderr.decode(errors='replace')[-3000:]}")
    found, at = [], 0
    while at < len(p.stdout):
        result, used, n = struct.unpack_from("<iII", p.stdout, at)
        found.append((result, used, p.stdout[at + 12 : at + 12 + n]))
        at += 12 + n
    assert len(found) == len(cases)
    return found


def check(what, found, expected):
    if found != expected:
        short = lambda r: (r[0], r[1], len(r[2]), r[2][:40])
        sys.exit(f"{what}: got {short(found)}, not {short(expected)}")


def packed(form, plain, level=9, strategy=zlib.Z_DEFAULT_STRATEGY, wbits=15, flush=None):
    c = zlib.compressobj(level, zlib.DEFLATED, {RAW: -wbits, ZLIB: wbits, GZIP: 16 + wbits}[form], 8, strategy)
    if flush is None:
        return c.compress(plain) + c.flush()
    half = len(plain) // 2
    return c.compress(plain[:half]) + c.flush(flush) + c.compress(plain[half:]) + c.flush()


# ---- Streams made by hand -------------------------------------------------------------------------


class Bits:
    def __init__(self):
        self.value = self.count = 0

    def put(self, value, bits):  # the lowest bit first, as numbers are stored
        self.value |= value << self.count
        self.count += bits
        return self

    def code(self, value, bits):  # the highest bit first, as Huffman codes are stored
        for i in reversed(range(bits)):
            self.put(value >> i & 1, 1)
        return self

    def to_byte(self):
        self.count += -self.count % 8
        return self

    def raw(self, data):
        return self.to_byte().put(int.from_bytes(data, "little"), 8 * len(data))

    def bytes(self):
        return self.value.to_bytes((self.count + 7) // 8, "little")


def codes(lengths):
    """-> the code of each symbol, as RFC 1951 assigns them"""
    code, found = 0, {}
    for bits in range(1, 16):
        for symbol, length in enumerate(lengths):
            if length == bits:
                found[symbol] = code
                code += 1
        code <<= 1
    return found


def dynamic(b, lits, dists, count=None, count_dists=None):
    """Starts a last block with these code lengths. Each length is written by itself with 4 bits"""
    order = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]
    b.put(1, 1).put(2, 2).put((count or len(lits)) - 257, 5).put((count_dists or len(dists)) - 1, 5).put(19 - 4, 4)
    for symbol in order:
        b.put(4 if symbol < 16 else 0, 3)
    for length in [*lits, *dists]:
        b.code(length, 4)
    return b


def fixed(b, last=1):
    return b.put(last, 1).put(1, 2)


def fixed_symbol(b, symbol):
    if symbol < 144:
        return b.code(0x30 + symbol, 8)
    if symbol < 256:
        return b.code(0x190 + symbol - 144, 9)
    if symbol < 280:
        return b.code(symbol - 256, 7)
    return b.code(0xC0 + symbol - 280, 8)


def lits(**lengths):
    """Code lengths of the literals and lengths: lits(s0=2, s256=1)"""
    all_ = [0] * 257
    for name, length in lengths.items():
        symbol = int(name[1:])
        all_ += [0] * (symbol + 1 - len(all_))
        all_[symbol] = length
    return all_


def copy_at(distance, before):
    """`before` bytes in a stored block, then a copy of 3 bytes from `distance` back. -> stream, what comes out"""
    data = rnd.randbytes(before)
    b = Bits().put(0, 3)
    for at in range(0, before, 65535):
        part = data[at : at + 65535]
        b.raw(struct.pack("<HH", len(part), len(part) ^ 0xFFFF) + part).put(0, 3)
    b.raw(b"\0\0\xff\xff")  # an empty stored block, so that the next one starts at a byte
    high = (distance - 1).bit_length()
    symbol = distance - 1 if distance <= 4 else 2 * high - 2 + ((distance - 1) >> (high - 2) & 1)
    extra = max(symbol // 2 - 1, 0)
    base = symbol + 1 if symbol < 2 else ((2 + (symbol & 1)) << extra) + 1
    fixed_symbol(fixed(b), 257).code(symbol, 5).put(distance - base, extra)
    fixed_symbol(b, 256)
    out = bytearray(data)
    for _ in range(3):
        out.append(out[-distance] if distance <= len(out) else 0)
    return b.bytes(), bytes(out)


def gzip_with(plain, extra=None, name=None, comment=None, head_crc=False, flags=0):
    head = bytes([0x1F, 0x8B, 8, flags | (2 if head_crc else 0) | (4 if extra is not None else 0) | (8 if name is not None else 0)
                  | (16 if comment is not None else 0), 1, 2, 3, 4, 0, 255])  # fmt: skip
    if extra is not None:
        head += struct.pack("<H", len(extra)) + extra
    if name is not None:
        head += name + b"\0"
    if comment is not None:
        head += comment + b"\0"
    if head_crc:
        head += struct.pack("<H", zlib.crc32(head) & 0xFFFF)
    return head + packed(RAW, plain) + struct.pack("<II", zlib.crc32(plain), len(plain) & 0xFFFFFFFF)


# ---- What zlib says -------------------------------------------------------------------------------


def reference(form, data):
    """-> (complete, input used, output as far as zlib gave it). Not complete: damaged or too short"""
    d, out, given = zlib.decompressobj(WBITS[form]), b"", 0
    try:
        while given < len(data) and not d.eof:
            out += d.decompress(data[given : given + 64])
            given = min(given + 64, len(data))
    except zlib.error:
        return False, 0, out
    return d.eof, given - len(d.unused_data), out


def compare(what, cases, window=WINDOW):
    """cases: (form, stream). With the whole window the result is that of zlib; with less it may end with E_WINDOW. Never
    does a wrong byte come out"""
    ends = 0
    for (form, data), found in zip(cases, run([case(form, data, window, seed=i) for i, (form, data) in enumerate(cases)])):
        complete, used, out = reference(form, data)
        result, ours_used, ours = found
        n = min(len(out), len(ours))
        fits = result == E_WINDOW and window < WINDOW
        right = (result, ours_used, ours) == (END, used, out) if complete and not fits else result != END and ours[:n] == out[:n]
        if not right:
            sys.exit(f"{what}: zlib says {complete, used, len(out)}, ours {result, ours_used, len(ours)} for {form} {data.hex()}")
        ends += result == END
    return ends


def damaged(data):
    data = bytearray(data)
    for _ in range(rnd.choice((1, 1, 1, 2, 5))):
        kind = rnd.randrange(5)
        at = rnd.randrange(len(data))
        if kind < 2:
            data[at] ^= 1 << rnd.randrange(8)
        elif kind == 2:
            data[at] = rnd.randrange(256)
        elif kind == 3:
            del data[at : at + rnd.randrange(1, 4)]
        else:
            data[at:at] = rnd.randbytes(rnd.randrange(1, 4))
    return bytes(data) or b"\0"


# ---- Tests ----------------------------------------------------------------------------------------

TEXT = (ROOT / "LICENSE").read_bytes()
CODE = (ROOT / "pico/inflate/inflate.c").read_bytes()


SQUARES = (
    "55d0310e03310804c07e5fe127188cb179ce4949913239e5ff873bb65c690503bddddffff57bbfdae76e1d52a3406b348c1a034665c7ac5927bce6e1"
    "58342db06b7643d4bc05d269414f1efb343b441433c8605640181a0e616a5ac5199f1de2eace39041e9abb824fcc8f91d9d2ac6436cb0ebf751b94cc53034ae6b91c4a664fb392d94f87ccebcc21f33abbf8cde97900"
)


def test_known():
    """Streams that did not come from the zlib of this PC at the time of the test"""
    hello = b"hello hello hello hello\n"
    known = [
        (RAW, "010500faff68656c6c6f", b"hello"),  # stored
        (RAW, "cb48cdc9c90700", b"hello"),  # fixed codes
        (RAW, "cb48cdc9c957c84027b900", hello),  # fixed codes with a copy
        (RAW, "0300", b""),
        (ZLIB, "789c4b040000620062", b"a"),
        (ZLIB, "7801010100feff61" "00620062", b"a"),
        (ZLIB, "78da030000000001", b""),
        (GZIP, "1f8b08000000000000030300" "00000000" "00000000", b""),
        (GZIP, "1f8b0808000000000003" "612e74787400" "cb48cdc9c957c84027b900" "0088590b" "18000000", hello),  # with a name
        (RAW, "4b4c2a4a4c4e4c015103c60400", b"abracadabra" * 12),  # by zopfli
        (RAW, "4b4c4a4e494d4bcfc8cccacec9cdcb2f282c2a2e292d2bafa8ac22478678300a00", bytes(range(97, 123)) * 3 + b"z" * 300),
        (RAW, SQUARES, b"".join(b"%d squared is %d\n" % (i, i * i) for i in range(30))),  # a block with codes of its own
    ]
    for (form, stream, plain), found in zip(known, run([case(form, bytes.fromhex(s)) for form, s, _ in known])):
        check(f"known stream {stream}", found, (END, len(stream) // 2, plain))


def test_round_trips():
    plains = [b"", b"a", b"ab" * 5, TEXT, CODE, bytes(70000), b"\xff" * 70000, rnd.randbytes(3000), CODE[:5000] + rnd.randbytes(70000) + CODE,
              bytes(rnd.choice(b"ab") for _ in range(40000)), rnd.randbytes(40000) * 3]  # fmt: skip
    strategies = [zlib.Z_DEFAULT_STRATEGY, zlib.Z_FILTERED, zlib.Z_HUFFMAN_ONLY, zlib.Z_RLE, zlib.Z_FIXED]
    cases, expected = [], []
    for form in WBITS:
        for plain in plains:
            streams = [packed(form, plain, level, strategy) for level in range(10) for strategy in strategies]
            streams += [packed(form, plain, 6, flush=f) for f in (zlib.Z_SYNC_FLUSH, zlib.Z_FULL_FLUSH)]
            for stream in streams:
                cases.append(case(form, stream, seed=len(cases)))
                expected.append((END, len(stream), plain))
    for name, extra in [("name", dict(name=b"a name")), ("all", dict(extra=b"12345", name=b"n", comment=b"c" * 300, head_crc=True)),
                        ("crc", dict(head_crc=True)), ("no extra", dict(extra=b"")), ("text", dict(flags=1))]:  # fmt: skip
        stream = gzip_with(TEXT, **extra)
        cases.append(case(GZIP, stream))
        expected.append((END, len(stream), TEXT))
    for i, (found, right) in enumerate(zip(run(cases), expected)):
        check(f"round trip {i}", found, right)
    # What follows a stream is not taken
    for form in WBITS:
        for plain in (TEXT, b"a", b""):
            stream = packed(form, plain)
            for seed, found in enumerate(run([case(form, stream + bytes(20), seed=seed, pieces=seed % 9) for seed in range(40)])):
                check(f"bytes after the end, seed {seed}", found, (END, len(stream), plain))
    return len(cases)


def small_streams():
    plain = CODE[:700]
    streams = [(form, packed(form, plain, level, strategy), plain) for form in WBITS
               for level, strategy in ((0, 0), (9, 0), (9, zlib.Z_FIXED), (9, zlib.Z_HUFFMAN_ONLY))]  # fmt: skip
    streams.append((GZIP, gzip_with(plain, extra=b"abc", name=b"name", comment=b"comment", head_crc=True), plain))
    streams.append((RAW, packed(RAW, bytes(600)), bytes(600)))
    streams.append((RAW, packed(RAW, plain, 6, flush=zlib.Z_FULL_FLUSH), plain))
    return streams


def test_pieces():
    count = 0
    for form, stream, plain in small_streams():
        sizes = [(n, 0) for n in range(1, len(stream) + 1)] + [(0, n) for n in range(1, 300)] + [(1, 1), (2, 1), (1, 2)]
        for (pieces, room), found in zip(sizes, run([case(form, stream, WINDOW, p, r, seed=p + r) for p, r in sizes])):
            check(f"pieces of {pieces} in and {room} out", found, (END, len(stream), plain))
        count += len(sizes)
    big = CODE + rnd.randbytes(5000) + CODE + bytes(100000)
    for form in WBITS:
        stream = packed(form, big)
        for seed, found in enumerate(run([case(form, stream, seed=seed) for seed in range(50)])):
            check(f"random pieces, seed {seed}", found, (END, len(stream), big))
    return count


def test_cut():
    count = 0
    for form, stream, plain in small_streams():
        for n, (result, used, out) in enumerate(run([case(form, stream[:n], seed=n) for n in range(len(stream))])):
            if result != MORE or used != n or not plain.startswith(out):
                sys.exit(f"a stream cut after {n} of {len(stream)} bytes: {result, used, len(out)}")
        count += len(stream)
    return count


def test_every_bit():
    """Each single bit changed. Some are of no meaning: the bits before a stored block, the time in the header of gzip"""
    count = passed = 0
    for form, stream, plain in small_streams():
        changed = [stream[: i // 8] + bytes([stream[i // 8] ^ 1 << i % 8]) + stream[i // 8 + 1 :] for i in range(8 * len(stream))]
        passed += compare("one bit changed", [(form, s) for s in changed])
        count += len(changed)
    return count, passed


def test_malformed():
    d = lambda *a, **k: dynamic(Bits(), *a, **k)
    two = [1, 1]
    end_only = lits(s256=1)
    cases = [
        # blocks
        ("a block of kind 3", RAW, Bits().put(1, 1).put(3, 2), E_BLOCK),
        ("a stored block whose lengths differ", RAW, Bits().put(1, 3).raw(b"\x01\x00\x01\x00a"), E_BLOCK),
        ("a stored block with both lengths 0", RAW, Bits().put(1, 3).raw(b"\x00\x00\x00\x00"), E_BLOCK),
        # how many codes
        ("287 literal and length codes", RAW, Bits().put(1, 1).put(2, 2).put(30, 5).put(0, 5).put(0, 4).raw(bytes(40)), E_CODE),
        ("31 distance codes", RAW, Bits().put(1, 1).put(2, 2).put(0, 5).put(30, 5).put(0, 4).raw(bytes(40)), E_CODE),
        ("287 codes in a block that is right but for that", RAW, d(lits(s0=1, s256=1) + [0] * 30, two).code(1, 1), E_CODE),
        ("31 distance codes in such a block", RAW, d(lits(s0=1, s256=1), two + [0] * 29).code(1, 1), E_CODE),
        # the code of the lengths: 16, 17, 18, 0 come first
        ("too many codes for the lengths", RAW, Bits().put(1, 1).put(2, 2).put(0, 14).put(1, 3).put(1, 3).put(1, 3).put(0, 3), E_CODE),
        ("too few codes for the lengths", RAW, Bits().put(1, 1).put(2, 2).put(0, 14).put(0, 9).put(1, 3), E_CODE),
        ("no codes for the lengths", RAW, Bits().put(1, 1).put(2, 2).put(0, 14).put(0, 12), E_CODE),
        ("a repeat with nothing before", RAW, Bits().put(1, 1).put(2, 2).put(0, 14).put(1, 3).put(0, 6).put(1, 3).code(1, 1).put(0, 2), E_CODE),
        ("a repeat over the end", RAW,
         Bits().put(1, 1).put(2, 2).put(0, 14).put(0, 6).put(1, 3).put(1, 3).code(1, 1).put(127, 7).code(1, 1).put(127, 7), E_CODE),  # fmt: skip
        # the codes of a block
        ("no code for the end of the block", RAW, d(lits(s0=1, s1=1), two), E_CODE),
        ("too many literal codes", RAW, d(lits(s0=1, s1=1, s256=1), two), E_CODE),
        ("too few literal codes", RAW, d(lits(s0=2, s256=2), two), E_CODE),
        ("too many distance codes", RAW, d(lits(s0=1, s256=1), [1, 1, 1]), E_CODE),
        ("too few distance codes", RAW, d(lits(s0=1, s256=1), [2, 2]), E_CODE),
        ("a literal code that stands for nothing", RAW, d(end_only, [0]).code(1, 1).raw(bytes(4)), E_CODE),
        ("a distance without distance codes", RAW, d(lits(s0=2, s256=2, s257=1), [0]).code(2, 2).code(0, 1).raw(bytes(4)), E_CODE),
        ("length code 286", RAW, fixed_symbol(fixed(Bits()), 286).raw(bytes(4)), E_CODE),
        ("length code 287", RAW, fixed_symbol(fixed(Bits()), 287).raw(bytes(4)), E_CODE),
        ("distance code 30", RAW, fixed_symbol(fixed_symbol(fixed(Bits()), 65), 257).code(30, 5).raw(bytes(4)), E_CODE),
        ("distance code 31", RAW, fixed_symbol(fixed_symbol(fixed(Bits()), 65), 257).code(31, 5).raw(bytes(4)), E_CODE),
        # copies
        ("a copy at the start", RAW, fixed_symbol(fixed(Bits()), 257).code(0, 5), E_DISTANCE),
        ("a copy from 2 back after 1 byte", RAW, fixed_symbol(fixed_symbol(fixed(Bits()), 65), 257).code(1, 5), E_DISTANCE),
        ("a copy from 32768 back after 32767 bytes", RAW, copy_at(32768, 32767)[0], E_DISTANCE),
        # wrappers
        ("zlib: another method", ZLIB, b"\x77\x9d" + packed(RAW, b"a") + bytes(4), E_HEADER),
        ("zlib: a window of 64 KB", ZLIB, b"\x88\x1c" + packed(RAW, b"a") + bytes(4), E_HEADER),
        ("zlib: a wrong check of the header", ZLIB, b"\x78\x9d" + packed(RAW, b"a") + bytes(4), E_HEADER),
        ("zlib: a preset dictionary", ZLIB, b"\x78\xbb" + bytes(4) + packed(RAW, b"a") + bytes(4), E_HEADER),
        ("zlib: a wrong sum", ZLIB, packed(ZLIB, TEXT)[:-1] + bytes([packed(ZLIB, TEXT)[-1] ^ 1]), E_CHECK),
        ("zlib: the sum of gzip", ZLIB, packed(ZLIB, TEXT)[:-4] + struct.pack(">I", zlib.crc32(TEXT)), E_CHECK),
        ("gzip: the first byte", GZIP, b"\x1e" + packed(GZIP, TEXT)[1:], E_HEADER),
        ("gzip: the second byte", GZIP, b"\x1f\x8c" + packed(GZIP, TEXT)[2:], E_HEADER),
        ("gzip: another method", GZIP, b"\x1f\x8b\x07" + packed(GZIP, TEXT)[3:], E_HEADER),
        ("gzip: a flag that is reserved", GZIP, gzip_with(TEXT, flags=0x20), E_HEADER),
        ("gzip: a wrong sum of the header", GZIP, gzip_with(TEXT, name=b"a", head_crc=True).replace(b"a\0", b"b\0", 1), E_HEADER),
        ("gzip: a wrong sum", GZIP, packed(GZIP, TEXT)[:-5] + bytes([packed(GZIP, TEXT)[-5] ^ 0x80]) + packed(GZIP, TEXT)[-4:], E_CHECK),
        ("gzip: a wrong length", GZIP, packed(GZIP, TEXT)[:-1] + b"\x01", E_CHECK),
        ("gzip: the sum of zlib", GZIP, packed(GZIP, TEXT)[:-8] + struct.pack("<II", zlib.adler32(TEXT), len(TEXT)), E_CHECK),
        ("zlib given as gzip", GZIP, packed(ZLIB, TEXT), E_HEADER),
        ("gzip given as zlib", ZLIB, packed(GZIP, TEXT), E_HEADER),
        # not malformed
        ("a block with nothing but its end", RAW, d(end_only, [0]).code(0, 1), END),
        ("one distance code of one bit", RAW, d(lits(s65=2, s256=2, s257=1), [1]).code(2, 2).code(0, 1).code(0, 1).code(3, 2), END),
    ]
    streams = [(form, b if isinstance(b, bytes) else b.bytes()) for _, form, b, _ in cases]
    for (what, form, _, expected), (_, stream), (result, _, out) in zip(cases, streams, run([case(*s, seed=3) for s in streams])):
        complete, _, theirs = reference(form, stream)
        if result != expected or complete != (expected == END) or (complete and out != theirs):
            sys.exit(f"{what}: result {result}, not {expected}; zlib {'takes' if complete else 'refuses'} it")
    compare("malformed streams", streams)  # in other pieces
    return len(cases)


def test_windows():
    count = 0
    for distance in (1, 2, 3, 4, 5, 255, 256, 257, 1000, 4096, 24577, 32767, 32768):
        stream, plain = copy_at(distance, distance + rnd.randrange(3) * 40000)
        sizes = [(distance, END), (distance + 1, END), (WINDOW, END), (WINDOW + 5, END), (1 << 20, END)]
        sizes += [(distance - 1, E_WINDOW), (distance // 2, E_WINDOW), (1, E_WINDOW)] if distance > 1 else []
        for (size, expected), (result, used, out) in zip(sizes, run([case(RAW, stream, size, seed=size) for size, _ in sizes])):
            right = (used, out) == (len(stream), plain) if expected == END else plain.startswith(out)
            if result != expected or not right:
                sys.exit(f"a copy from {distance} back with a window of {size}: result {result}, {len(out)} bytes")
        count += len(sizes)
    # what zlib packs for a small window fits in it, and a stream without copies in one byte
    far = rnd.randbytes(20000) + CODE + rnd.randbytes(20000) + CODE
    for bits in range(9, 16):
        for form in WBITS:
            stream = packed(form, far, wbits=bits)
            check(f"packed for a window of {1 << bits}", run([case(form, stream, 1 << bits, seed=bits)])[0], (END, len(stream), far))
    check("a window of 1 byte", run([case(ZLIB, packed(ZLIB, CODE, 0), 1), case(ZLIB, packed(ZLIB, CODE, 9, zlib.Z_HUFFMAN_ONLY), 1)]),
          [(END, len(packed(ZLIB, CODE, 0)), CODE), (END, len(packed(ZLIB, CODE, 9, zlib.Z_HUFFMAN_ONLY)), CODE)])  # fmt: skip
    return count


def test_damage(rounds):
    sources = [(form, stream) for form, stream, _ in small_streams()]
    sources += [(form, packed(form, plain, level)) for form in WBITS for plain in (CODE[:9000], rnd.randbytes(300) * 20) for level in (1, 9)]
    ends = 0
    for window in (WINDOW, WINDOW, 1024, 100, 7):
        cases = [(form, damaged(stream)) for form, stream in (rnd.choice(sources) for _ in range(rounds))]
        ends += compare(f"random damage, window {window}", cases, window)
    return 5 * rounds, ends


def fuzz(folder, minutes):
    clang = os.environ.get("CLANG", "/opt/homebrew/opt/llvm/bin/clang")
    target, corpus = Path(folder, "fuzz"), Path(folder, "corpus")
    subprocess.run([clang, *FLAGS, "-DFUZZ", "-fsanitize=fuzzer,address,undefined", *SOURCES, "-lz", "-o", target], check=True)
    corpus.mkdir()
    for i, (form, stream, _) in enumerate(small_streams()):
        for j, choice in enumerate((b"\x01\0\0", b"\x10\x20\x31", b"\0\x03\x08")):  # window and pieces, see tests/deflate/deflate.c
            Path(corpus, f"{i}_{j}").write_bytes(bytes([form]) + choice + stream)
    subprocess.run([target, f"-max_total_time={int(60 * minutes)}", "-max_len=20000", "-print_final_stats=1", corpus], check=True)


with tempfile.TemporaryDirectory() as folder:
    if "--fuzz" in sys.argv:
        fuzz(folder, float(sys.argv[sys.argv.index("--fuzz") + 1]))
        sys.exit()
    program = Path(folder, "deflate")
    subprocess.run(["cc", *FLAGS, "-fsanitize=address,undefined", *SOURCES, "-o", program], check=True)
    test_known()
    print(f"{test_round_trips()} round trips")
    print(f"{test_pieces()} sizes of pieces")
    print(f"{test_cut()} streams cut off")
    print("%d streams with one bit changed, as zlib sees them; %d of them are still valid" % test_every_bit())
    print(f"{test_malformed()} malformed streams")
    print(f"{test_windows()} windows")
    print("%d damaged streams, as zlib sees them; %d of them are still valid" % test_damage(4000))
    if "--long" in sys.argv:
        end = time.monotonic() + 60 * float(sys.argv[sys.argv.index("--long") + 1])
        rnd.seed()
        while time.monotonic() < end:
            test_damage(4000)
print("ok")
