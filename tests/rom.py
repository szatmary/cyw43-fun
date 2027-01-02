"""The general-purpose functions of the ROM of the Wi-Fi CPU (regs/rom.csv: C library, checksums, hashes, keys) in an
emulator, against test vectors of the standards and against Python, with random input at every alignment:

    python tests/rom.py ROM      ROM is a private dump, written by `tools/rom_dump.py read PORT report.json --dump ROM`

Prints what each costs. The cycles are calculated with the instruction timings of the Cortex-M3 and are no measurement.
Needs the Python packages unicorn and capstone. No board."""

import csv
import hashlib
import hmac
from pathlib import Path
import random
import struct
import sys
import zlib

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm import *
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_MCLASS, UC_MODE_THUMB, Uc, UcError
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_SP

ROOT = Path(__file__).resolve().parents[1]
ROM = {r["name"]: int(r["addr"], 16) for r in csv.DictReader(open(ROOT / "regs/rom.csv", encoding="utf-8"))}
SHA256 = "915edc5880a961032af35a009d842323981a74a81afbfc955206d60943f6089e"  # of the ROM that rom.csv describes
BASE, RAM, STACK, RETURN = 0x800000, 0x80000, 0x7F000, 0x7FFF0
A, B, C, D = 0x20000, 0x28000, 0x30000, 0x38000  # memory for arguments
LOADS = (ARM_INS_LDR, ARM_INS_LDRB, ARM_INS_LDRH, ARM_INS_LDRSB, ARM_INS_LDRSH, ARM_INS_STR, ARM_INS_STRB, ARM_INS_STRH)
MANY = (ARM_INS_PUSH, ARM_INS_POP, ARM_INS_LDM, ARM_INS_STM, ARM_INS_STMDB, ARM_INS_LDMDB)
LONG = (ARM_INS_UMULL, ARM_INS_SMULL, ARM_INS_UMLAL, ARM_INS_SMLAL)


class Chip:
    """The ROM and empty RAM; none of the registers of the chip, so a function that needs them fails"""

    def __init__(c, rom):
        c.u = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        c.u.mem_map(0, RAM)
        c.u.mem_map(BASE, len(rom))
        c.u.mem_write(BASE, rom)
        c.u.mem_write(0x3C0, struct.pack("<I", 0x08070A))  # as start.c: the AES of the ROM wants its rounds here
        c.u.mem_write(RETURN, b"\x00\xbf\x00\xbf")
        c.decode = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
        c.decode.detail = True
        c.costs, c.cycles, c.next = {}, 0, None
        c.u.hook_add(UC_HOOK_CODE, c.count)

    def cost(c, code, at):
        """cycles of one instruction, without the two more after a branch that is taken"""
        i = next(c.decode.disasm(code, at, 1), None)
        if i is None:
            return 1
        if i.id in MANY:
            return 1 + sum(o.type == ARM_OP_REG for o in i.operands) - (i.id not in (ARM_INS_PUSH, ARM_INS_POP))
        if i.id in (ARM_INS_UDIV, ARM_INS_SDIV):
            return 7  # 2 to 12
        return 2 if i.id in LOADS else 4 if i.id in LONG else 1

    def count(c, u, at, size, _):
        if at != c.next:
            c.cycles += 2
        if at not in c.costs:
            c.costs[at] = c.cost(bytes(u.mem_read(at, size)), at)
        c.cycles += c.costs[at]
        c.next = at + size

    def write(c, at, data):
        c.u.mem_write(at, bytes(data))

    def read(c, at, n):
        return bytes(c.u.mem_read(at, n))

    def call(c, name, *args):
        """-> r0. The fifth argument and later ones go on the stack"""
        for i, v in enumerate(args[:4]):
            c.u.reg_write(UC_ARM_REG_R0 + i, v & 0xFFFFFFFF)
        sp = STACK - 4 * len(args[4:])
        c.write(sp, struct.pack("<%dI" % len(args[4:]), *args[4:]))
        c.u.reg_write(UC_ARM_REG_SP, sp)
        c.u.reg_write(UC_ARM_REG_LR, RETURN | 1)
        c.cycles, c.next = 0, ROM[name]
        try:
            c.u.emu_start(ROM[name] | 1, RETURN, count=200_000_000)
        except UcError as e:
            sys.exit(f"rom.py: {name}{args} left the ROM and the RAM at {c.u.reg_read(UC_ARM_REG_PC):#x}: {e}")
        if c.u.reg_read(UC_ARM_REG_PC) != RETURN:
            sys.exit(f"rom.py: {name}{args} does not return")
        return c.u.reg_read(UC_ARM_REG_R0)


def sign(x):
    x -= (x & 0x80000000) << 1
    return (x > 0) - (x < 0)


def some(n, low=0):
    return bytes(random.randrange(low, 256) for _ in range(n))


def text(n):
    return some(n, 1) + b"\0"


def check(what, good):
    if not good:
        sys.exit(f"rom.py: {what} is wrong")


def library(c, costs):
    for name in "MEMCPY", "MEMMOVE":
        for n in [*range(70), 200, 256, 1460, 1500]:
            for to in range(4):
                for source in range(4):
                    data = some(n)
                    c.write(A, bytes(1700))
                    c.write(B + source, data)
                    check(f"what {name} returns", c.call(name, A + 8 + to, B + source, n) == A + 8 + to)
                    costs[name, n, "both" if not to | source else "alike" if to == source else "apart"] = c.cycles
                    check(f"{name} of {n} bytes", c.read(A, 1700) == bytes(8 + to) + data + bytes(1692 - to - n))
    for n in 1, 5, 16, 33, 100:
        for shift in -17, -4, -1, 1, 3, 4, 20:
            data = bytearray(some(300))
            c.write(A, data)
            c.call("MEMMOVE", A + 100 + shift, A + 100, n)
            data[100 + shift : 100 + shift + n] = data[100 : 100 + n]
            check(f"MEMMOVE by {shift}", c.read(A, 300) == data)
    for n in [*range(40), 300]:
        for kind in range(6):
            a, at = some(n), kind & 1
            b = bytearray(a)
            if n and kind:
                b[random.randrange(n)] = random.randrange(256)
            c.write(A + at, a)
            c.write(B, b)
            check(f"MEMCMP of {n} bytes", sign(c.call("MEMCMP", A + at, B, n)) == (a > b) - (a < b))
            if a == b:
                costs["MEMCMP", n] = c.cycles
    for n in [*range(40), 200]:
        for at in range(4):
            a = text(n)
            c.write(A + at, a + b"\x55")
            check("STRLEN", c.call("STRLEN", A + at) == n)
            costs["STRLEN", n] = c.cycles
            for kind in range(4):
                b = bytearray(a)
                if kind == 1 and n:
                    b[random.randrange(n)] = random.randrange(1, 256)
                b = bytes(b[: n // 2] + b"\0" if kind == 2 else b[:-1] + b"x\0" if kind == 3 else b)
                c.write(B, b + b"\xaa")
                x, y = a[:-1], b[:-1]
                check("STRCMP", sign(c.call("STRCMP", A + at, B)) == (x > y) - (x < y))
                if x == y:
                    costs["STRCMP", n] = c.cycles
                for m in 0, n // 2, n, n + 1, n + 5:
                    check("STRNCMP", sign(c.call("STRNCMP", A + at, B, m)) == (x[:m] > y[:m]) - (x[:m] < y[:m]))
            for m in 0, n // 2, n, n + 1, n + 7:
                c.write(C, b"\xee" * 260)
                check("what STRNCPY returns", c.call("STRNCPY", C + 4 + at, A + at, m) == C + 4 + at)
                want = bytearray(b"\xee" * 260)
                want[4 + at : 4 + at + m] = (a[:n] + bytes(m))[:m]
                check("STRNCPY", c.read(C, 260) == want)
            for wanted in (a[n // 2], 0x41) if n else (0x41,):
                last = a[:n].rfind(bytes([wanted]))
                check("STRRCHR", c.call("STRRCHR", A + at, wanted) == (A + at + last if last >= 0 else 0))


def prf(key, label, data, n):
    return b"".join(hmac.new(key, label + b"\0" + data + bytes([i]), hashlib.sha1).digest() for i in range(n // 20 + 1))[:n]


def kdf(key, label, data, n):
    parts = (hmac.new(key, struct.pack("<H", i) + label + data + struct.pack("<H", n * 8), hashlib.sha256).digest() for i in range(1, n // 32 + 2))
    return b"".join(parts)[:n]


def hashes(c, costs):
    c.write(A, b"123456789")
    check("CRC32", c.call("CRC32", A, 9, 0xFFFFFFFF) ^ 0xFFFFFFFF == zlib.crc32(b"123456789"))
    for n in 0, 1, 55, 56, 64, 76, 98, 119, 1000:
        data = some(n)
        c.write(A + 1, data)
        for name, order, h in ("MD5", (C, D), hashlib.md5), ("SHA1", (D, C), hashlib.sha1), ("SHA256", (C, D), hashlib.sha256):
            c.call(name + "_INIT", D)
            c.call(name + "_UPDATE", D, A + 1, n // 3)
            c.call(name + "_UPDATE", D, A + 1 + n // 3, n - n // 3)
            c.call(name + "_FINAL", *order)
            check(f"{name} of {n} bytes", c.read(C, h().digest_size) == h(data).digest())
        for keyed in 0, 1, 16, 32, 64, 65, 100:
            key = some(keyed)
            c.write(B + 3, key)
            c.call("HMAC_SHA1", A + 1, n, B + 3, keyed, C)
            costs["HMAC_SHA1", n] = c.cycles
            check("HMAC_SHA1", c.read(C, 20) == hmac.new(key, data, hashlib.sha1).digest())
            if keyed > 64:  # all but HMAC_SHA1 then hash what was on their stack
                continue
            c.call("HMAC_SHA256", B + 3, keyed, A + 1, n, C, D)
            costs["HMAC_SHA256", n] = c.cycles
            check("HMAC_SHA256", c.read(C, 32) == hmac.new(key, data, hashlib.sha256).digest() and c.read(D, 4) == b"\x20\0\0\0")
            label = b"Pairwise key expansion"
            c.write(D + 4, label)
            for wanted in (1, 20, 48, 60, 64, 100) if len(label) + n <= 120 else ():  # they keep label and data on their stack
                c.call("PRF_SHA1", B + 3, keyed, D + 4, len(label), A + 1, n, C, wanted)
                check("PRF_SHA1", c.read(C, wanted) == prf(key, label, data, wanted))
                c.call("KDF_SHA256", B + 3, keyed, D + 4, len(label), A + 1, n, C, wanted)
                check("KDF_SHA256", c.read(C, wanted) == kdf(key, label, data, wanted))
    state = bytes.fromhex("6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19")
    c.write(D, struct.pack("<8I", *struct.unpack(">8I", state)))
    c.write(A, b"abc\x80" + bytes(59) + b"\x18")
    c.call("SHA256_BLOCKS", D, A, 1, 0)
    check("SHA256_BLOCKS", struct.pack(">8I", *struct.unpack("<8I", c.read(D, 32))) == hashlib.sha256(b"abc").digest())


def aes(c, costs):
    key = bytes(range(32))
    block = bytes.fromhex("00112233445566778899aabbccddeeff")
    for n, out in (16, "69c4e0d86a7b0430d8cdb78070b4c55a"), (24, "dda97ca4864cdfe06eaf70a0ec0d7191"), (32, "8ea2b7ca516745bfeafc49904b496089"):
        c.write(A, key)
        c.write(B, block)
        rounds = c.call("AES_KEY_ENCRYPT", D, A, n * 8)  # FIPS 197, appendix C
        c.call("AES_ENCRYPT", D, rounds, B, C)
        costs["AES_ENCRYPT", n] = c.cycles
        check(f"AES_ENCRYPT with {n * 8} bits", rounds == n // 4 + 6 and c.read(C, 16).hex() == out)
        c.call("AES_DECRYPT", D, c.call("AES_KEY_DECRYPT", D, A, n * 8), C, C)
        check(f"AES_DECRYPT with {n * 8} bits", c.read(C, 16) == block)
    wrapped = (  # RFC 3394, 4.1, 4.3 and 4.6
        (16, 16, "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5"),
        (32, 16, "64e8c3f9ce0f5ba263e9777905818a2a93c8191e7d6e8ae7"),
        (32, 32, "28c9f404c4b810f4cbccb35cfb87f8263f5786e2d80ed326cbc7f0e71a99f43bfb988b9b7a02dd21"),
    )
    for keyed, n, out in wrapped:
        c.write(B, block + bytes(range(16)))
        check("what AES_WRAP returns", c.call("AES_WRAP", keyed, A, n, B, C) == 0)
        costs["AES_WRAP", keyed, n] = c.cycles
        check(f"AES_WRAP with {keyed * 8} bits", c.read(C, n + 8).hex() == out)
        check("what AES_UNWRAP returns", c.call("AES_UNWRAP", keyed, A, n + 8, C, D) == 0)
        costs["AES_UNWRAP", keyed, n] = c.cycles
        check("AES_UNWRAP", c.read(D, n) == (block + bytes(range(16)))[:n])
        for bit in range(0, (n + 8) * 8, 7):
            changed = bytearray.fromhex(out)
            changed[bit // 8] ^= 1 << bit % 8
            c.write(C, changed)
            check("AES_UNWRAP of changed data", c.call("AES_UNWRAP", keyed, A, n + 8, C, D) == 1)
    for n in 24, 40, 384:  # as long as group keys are
        data = some(n)
        c.write(B, data)
        c.call("AES_WRAP", 16, A, n, B, C)
        check("AES_UNWRAP of AES_WRAP", c.call("AES_UNWRAP", 16, A, n + 8, C, D) == 0 and c.read(D, n) == data)
    c.write(A, bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c"))  # RFC 4493, 4
    message = bytes.fromhex(
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710"
    )
    c.write(B + 1, message)
    macs = "bb1d6929e95937287fa37d129b756746", "070a16b46b4d4144f79bdd9dd04a287c", "dfa66747de9ae63030ca32611497c827", "51f0bebf7e3b9d92fc49741779363cfe"
    for n, mac in zip((0, 16, 40, 64), macs):
        c.call("AES_CMAC", B + 1, n, A, 16, C)
        costs["AES_CMAC", n] = c.cycles
        check(f"AES_CMAC of {n} bytes", c.read(C, 16).hex() == mac)


def passhash(c, costs):
    for password, name in (b"password", b"IEEE"), (b"ThisIsAPassword", b"ThisIsASSID"), (text(63)[:-1], some(32)):  # IEEE 802.11, J.4
        c.write(A, password + b"\0")
        c.write(B, name)
        check("what PASSHASH_START returns", c.call("PASSHASH_START", D, A, len(password), B, len(name)) == 0)
        steps, cycles = 0, 0
        while c.call("PASSHASH_STEP", D, 256):
            steps += 1
            cycles += c.cycles
        costs["PASSHASH"] = (cycles + c.cycles) / 8192
        c.call("PASSHASH_GET", D, C, 32)
        check("PASSHASH", steps == 31 and c.read(C, 32) == hashlib.pbkdf2_hmac("sha1", password, name, 4096, 32))
    c.write(A, b"short\0")
    check("PASSHASH_START with a short password", c.call("PASSHASH_START", D, A, 5, B, 4) == 0xFFFFFFFF)


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    rom = Path(sys.argv[1]).read_bytes()
    if hashlib.sha256(rom).hexdigest() != SHA256:
        sys.exit(f"rom.py: {sys.argv[1]} is not the ROM that regs/rom.csv describes (CYW43439 revision 5)")
    random.seed(1)
    c, costs = Chip(rom), {}
    for part in library, hashes, aes, passhash:
        part(c, costs)
    print("All agree with the standards. Cycles of a Cortex-M3, calculated:")
    for name in "MEMCPY", "MEMMOVE":
        for n in 6, 16, 64, 256, 1460:
            print(f"    {name:8} of {n:4}: {costs[name, n, 'both']:5} both aligned, {costs[name, n, 'alike']:5} off by the same, {costs[name, n, 'apart']:5} else")
    per = lambda name, n, m: (costs[name, n] - costs[name, m]) / (n - m)
    print(f"    MEMCMP    {per('MEMCMP', 300, 39):.1f} per byte, {costs['MEMCMP', 6]} for 6 bytes")
    print(f"    STRLEN    {per('STRLEN', 200, 39):.1f} per byte   STRCMP  {per('STRCMP', 200, 39):.1f} per byte")
    print(f"    HMAC_SHA1 {costs['HMAC_SHA1', 55]} for 55 bytes, {costs['HMAC_SHA1', 1000]} for 1000   HMAC_SHA256 {costs['HMAC_SHA256', 55]} and {costs['HMAC_SHA256', 1000]}")
    print(f"    AES_ENCRYPT {costs['AES_ENCRYPT', 16]} for a block with a key of 128 bits   AES_CMAC {costs['AES_CMAC', 16]} for 16 bytes, {costs['AES_CMAC', 64]} for 64")
    print(f"    AES_WRAP  {costs['AES_WRAP', 16, 16]} for a key of 16 bytes   AES_UNWRAP {costs['AES_UNWRAP', 16, 16]}")
    print(f"    PASSHASH  {costs['PASSHASH']:.0f} per round, {costs['PASSHASH'] * 8192 / 96e6:.1f} s for a key at 96 MHz")


if __name__ == "__main__":
    main()
