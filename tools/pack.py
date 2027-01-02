"""Packs images for the chip, which unpacks them itself (firmware/base/unpack.c). tools/wifi_firmware.py and tools/chip_build.py
use it; only the standard library is needed. By itself it writes the unpacker for the programs of cyw_host:

    python tools/pack.py OUT.c --gcc GCC

The encoder of liblzma has no setting that is the best for every image, so pack() tries them all and keeps the smallest
result, which tools/thumb_lzma.py then codes again with the contexts of our unpacker. Which setting won is remembered in .cache/pack of this checkout under the hash of the image: an image that did not
change is packed once more with that setting only. CYW_PACK_JOBS: how many settings are tried at a time, all processors
without it.
"""

import argparse, concurrent.futures, hashlib, lzma, os, pathlib, re, struct, subprocess, sys, zlib

import thumb_lzma

ROOT = pathlib.Path(__file__).resolve().parent.parent
CHIP = ROOT / "firmware/base"
H = (CHIP / "unpack.h").read_text()
number = lambda name: int(re.search(rf"(?:#define {name}|\b{name} =)\s+(\w+?)u?\b", H)[1], 0)
MODEL = dict(id=lzma.FILTER_LZMA1, lc=1, lp=1, pb=1)  # what liblzma packs for; thumb_lzma.Lzma reads just that
CONDITIONAL = number("UNPACK_CONDITIONAL")
FAR = 1 << 20  # how far back the unpacker in the chip can copy from: more than any image is long
# What the encoder may choose without a change for the unpacker: (match finder, depth of its search, nice length). The
# finder with hashes of 2 bytes mostly wins, at a depth where it does not find everything; the others are tried at one depth.
# The first of the smallest wins, so the order is part of the result
SETTINGS = [
    (finder, depth, nice)
    for finder, depths in (("MF_BT2", (1000, 64, 40, 32, 24, 16)), ("MF_BT3", (1000,)), ("MF_BT4", (1000,)))
    for depth in depths
    for nice in range(5, 274)
]
CACHE = ROOT / ".cache/pack"
RUNS, START = number("UNPACK_RUNS"), 2
WINDOW = number("UNPACK_WINDOW")  # of images that the Pico unpacks
WORK, CODE, JOB = number("UNPACK_WORK"), number("UNPACK_CODE"), 32
# A packed firmware is moved to just below this. Above are the work area, the stack and the NVRAM of the driver
FIRMWARE_END, STACK = 0x7C000, 0x7F000
assert FIRMWARE_END + WORK + 1024 <= STACK


def filter_code(data, packing, conditional=False, base=0):
    """Makes code easier to pack, or undoes it as restore_code() in firmware/base/unpack.c does. Targets of BL and B.W become
    absolute, those of long conditional branches too if `conditional`: that helps our code and harms the vendor firmware.
    LDR Rt, [pc, #n] gets the distance from the next unused literal, because compilers mostly use them in order.
    Words known to be literals are left alone. base: address of the data in the chip, a multiple of 4"""
    n = len(data) // 2
    h = list(struct.unpack_from(f"<{n}H", data))
    literals, following, i = set(), 0, 0  # numbers of words; following: the one after the last literal
    while i < n:
        a = h[i]
        if i // 2 in literals:
            i = (i | 1) + 1
        elif a >> 11 == 9:
            pc = (i + 2) // 2
            known = 0 <= following - pc < 256
            shift = following - pc if known else 0
            to = pc + (a & 0xFF if packing else (a + shift) & 0xFF)
            h[i] = a & 0xFF00 | ((a - shift) & 0xFF if packing else to - pc)
            literals.add(to)
            if not known or to >= following:
                following = to + 1
            i += 1
        elif a >> 11 < 29:
            i += 1
        else:  # 32 bits long
            b = h[i + 1] if i + 1 < n else 0
            here = base // 2 + i + 2
            if a & 0xF800 == 0xF000 and b & 0x9000 == 0x9000:
                s, j1, j2, low = a >> 10 & 1, b >> 13 & 1, b >> 11 & 1, (a & 0x3FF) << 11 | b & 0x7FF
                if packing:
                    v = (s << 23 | (1 ^ j1 ^ s) << 22 | (1 ^ j2 ^ s) << 21 | low) + here
                    s, j1, j2 = v >> 23 & 1, v >> 22 & 1, v >> 21 & 1
                else:
                    v = (s << 23 | j1 << 22 | j2 << 21 | low) - here
                    s = v >> 23 & 1
                    j1, j2 = 1 ^ s ^ v >> 22 & 1, 1 ^ s ^ v >> 21 & 1
                h[i : i + 2] = 0xF000 | s << 10 | v >> 11 & 0x3FF, b & 0xD000 | j1 << 13 | j2 << 11 | v & 0x7FF
            elif conditional and a & 0xF800 == 0xF000 and b & 0xD000 == 0x8000 and a & 0x380 != 0x380:
                v = (a >> 10 & 1) << 19 | (b >> 11 & 1) << 18 | (b >> 13 & 1) << 17 | (a & 0x3F) << 11 | b & 0x7FF
                v = v + here if packing else v - here
                low = b & 0xD000 | (v >> 17 & 1) << 13 | (v >> 18 & 1) << 11 | v & 0x7FF
                h[i : i + 2] = a & 0xFBC0 | (v >> 19 & 1) << 10 | v >> 11 & 0x3F, low
            i += 2
    return struct.pack(f"<{n}H", *h) + data[2 * n :]


def encode(data, window, setting):
    finder, depth, nice = setting
    filters = [dict(MODEL, dict_size=window, mode=lzma.MODE_NORMAL, mf=getattr(lzma, finder), depth=depth, nice_len=nice)]
    return lzma.compress(data, lzma.FORMAT_RAW, filters=filters)


def search(data, window):
    """-> the setting of SETTINGS that packs data smallest"""
    jobs = int(os.environ["CYW_PACK_JOBS"]) if "CYW_PACK_JOBS" in os.environ else os.cpu_count()
    print(f"pack.py: trying {len(SETTINGS)} settings of the encoder for {len(data)} bytes, once for this image", file=sys.stderr)
    with concurrent.futures.ThreadPoolExecutor(jobs) as pool:  # liblzma runs without the lock of Python
        sizes = list(pool.map(lambda setting: len(encode(data, window, setting)), SETTINGS))
    return SETTINGS[sizes.index(min(sizes))]


def best_setting(data, window):
    """search(), or what it found before for the same bytes, window and settings"""
    about = repr((MODEL, window, SETTINGS)).encode()
    file = CACHE / hashlib.sha256(hashlib.sha256(about).digest() + data).hexdigest()
    if file.exists():
        setting = tuple(int(word) if word.isdigit() else word for word in file.read_text().split())
        if setting not in SETTINGS:
            raise SystemExit(f"pack.py: {file} does not hold a setting of the encoder. Delete it")
        return setting
    setting = search(data, window)
    CACHE.mkdir(parents=True, exist_ok=True)
    new = file.with_name(f"{file.name}.{os.getpid()}")  # another build may write the same file now
    new.write_text(" ".join(map(str, setting)) + "\n")
    new.replace(file)
    return setting


def pack(data, window=FAR):
    """window: how far back the unpacker can copy from. The first byte says which filter was the better one"""
    tries = []
    for flags in (0, CONDITIONAL):
        code = filter_code(data, True, flags)
        stream = encode(code, window, best_setting(code, window))
        tries.append(bytes([flags]) + thumb_lzma.recode(stream, len(code))[1:])
    packed = min(tries, key=len)
    if filter_code(thumb_lzma.unpack(packed, len(data)), False, packed[0]) != data:
        raise SystemExit("pack.py: the packed image does not unpack to the same bytes")
    return packed


def keep(file, packed, plain):
    """Writes a packed image and what has to come out of it, for the unpackers on a PC in tests/"""
    file.write_bytes(struct.pack("<3I", len(packed), len(plain), zlib.crc32(plain)) + packed + plain)


def build(gcc, out, name, *options):
    """Compiles something small for the chip, without libraries -> its bytes"""
    flags = "-mcpu=cortex-m3 -mthumb -Wall -ffreestanding -nostdlib --param=min-pagesize=0 -Wl,--no-warn-rwx-segments".split()
    subprocess.run([gcc, *flags, *options, "-o", f"{name}.elf"], cwd=out, check=True)
    objcopy = re.sub(r"gcc(\.exe)?$", lambda m: "objcopy" + (m[1] or ""), gcc)
    subprocess.run([objcopy, "-O", "binary", f"{name}.elf", f"{name}.bin"], cwd=out, check=True)
    return (out / f"{name}.bin").read_bytes()


def unpacker(gcc, out):
    options = ["-O2", "-fno-tree-loop-distribute-patterns"]  # no memcpy()
    return build(gcc, out, "unpack", *options, f"-T{CHIP / 'unpack.ld'}", "-Wl,-e,entry", CHIP / "unpack.c")


def firmware(image, gcc, out):
    """-> (an image for address 0 that unpacks itself and starts, offset of the unpacker in it, its bytes, address of
    the job in the chip)"""
    code, packed = unpacker(gcc, out), pack(image)
    keep(out / "firmware.chip.packed", packed, image)
    size = len(code) + JOB + len(packed) + 3 & ~3
    to = FIRMWARE_END - size
    if len(image) > to:
        raise SystemExit("pack.py: the firmware is too large to unpack itself")
    job = struct.pack("<8I", RUNS, START, FIRMWARE_END, len(packed), 0, len(image), 0, zlib.crc32(image))
    defines = [f"-DTO={to:#x}", f"-DBYTES={size}", f"-DSTACK={STACK:#x}"]
    boot = build(gcc, out, "unpack_boot", *defines, "-Wl,-Ttext=0,-e,0", CHIP / "unpack_boot.S")
    return boot + (code + job + packed).ljust(size, b"\0"), len(boot), len(code), to + len(code)


def c_unpacker(code, size, job=0):
    """C source of what the host needs to unpack its own programs; job: address of the firmware's job, 0 without one"""
    return f"const cyw_unpacker_t cyw_unpacker = {{.code = {code}, .bytes = {size}, .firmware_job = {job:#x}}};\n"


def c_array(data):
    return "\n".join("    " + ",".join(map(str, data[i : i + 32])) + "," for i in range(0, len(data), 32))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("out", type=pathlib.Path)
    p.add_argument("--gcc", default="arm-none-eabi-gcc")
    a = p.parse_args()
    a.out.parent.mkdir(parents=True, exist_ok=True)
    code = unpacker(a.gcc, a.out.resolve().parent)
    a.out.write_text(
        '// Made by tools/pack.py from firmware/base/unpack.c\n#include "cyw/program.h"\n'
        f"static const uint8_t code[] __attribute__((aligned(4))) = {{\n{c_array(code)}\n}};\n"
        + c_unpacker("code", len(code))
    )


if __name__ == "__main__":
    main()
