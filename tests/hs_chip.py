"""Size of the handshake of TLS 1.3 on the chip next to the one of TLS 1.2 with BearSSL, and the instructions of each step in
an emulator: python tests/hs_chip.py. Needs arm-none-eabi-gcc, openssl, BEARSSL_PATH, MICRO_ECC_PATH and the Python packages
unicorn and cryptography. No board: the time is calculated from instructions and is no measurement."""

import collections
import concurrent.futures
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import time

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_BLOCK
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_SP

from hs_serve import P384, Client, identity
from hs_server import P256, X25519, Server, message, number, vector
from tls_server import NAME, Authority

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from chip_build import CFLAGS

MHZ = 96
ROM, STACK = 0x800000, 0x7F000
SHA256_BLOCKS, SHA256_CYCLES = 0x80FDB8, 68 * 64  # of a block, see firmware/base/rom.h
WORK_STACK = int(re.search(r"WORK_STACK = (\d+)", (ROOT / "firmware/sockets/tls_work.c").read_text())[1])

OLD = """tls_client_setup tls_client_begin tls_client_remember br_ssl_engine_inject_entropy
    br_ssl_engine_sendrec_buf br_ssl_engine_sendrec_ack br_ssl_engine_recvrec_buf br_ssl_engine_recvrec_ack""".split()
NEW = "hs_start hs_take hs_wipe later_take".split()
SERVER = "serve_start serve_take serve_wipe serve_identity_fits".split()
RECORDS = "tls_record_keys tls_reader_take tls_reader_left tls_seal tls_seal_begin tls_seal_text tls_seal_end br_hmac_drbg_init".split()


def run(*a):
    r = subprocess.run([str(x) for x in a], capture_output=True, text=True)
    assert not r.returncode, r.stderr
    return r.stdout


def compile_all(folder):
    """Returns the objects of each part"""
    bear, ecc, tls, crypto = Path(os.environ["BEARSSL_PATH"]), os.environ["MICRO_ECC_PATH"], ROOT / "firmware/tls", ROOT / "firmware/crypto"
    flags = [*CFLAGS, "-Os", "-w", f"-I{bear}/inc", f"-I{bear}/src", f"-I{ecc}", f"-I{tls}", f"-I{tls}/hs", f"-I{crypto}",
             f"-I{ROOT}/firmware/base", f"-I{ROOT}/include", "-DBR_USE_UNIX_TIME=0", "-DBR_USE_URANDOM=0"]
    rom = "sysrng.c", "sha2small.c", "aes_common.c", "aes_big_enc.c"  # as in tls.cmake
    parts = {
        "BearSSL": [f for f in (bear / "src").rglob("*.c") if f.name not in rom],
        "micro-ecc": [crypto / "ecc.c"],
        "Monocypher": [crypto / "crypto_slices.c", crypto / "monocypher-ed25519.c"],
        "both use": [*(tls / f for f in ("certificates.c", "ec.c", "rsa.c", "key.c", "rom_crypto.c")),
                     *(crypto / f for f in ("sha256_rom.c", "sha256.c", "hash.c"))],
        "tls_client.c": [tls / "tls_client.c"],
        "tls_record.c": [tls / "tls_record.c", tls / "aead.c"],
        "hs": sorted((tls / "hs").glob("*.c")),
        "test": [ROOT / "tests/hs_chip.c"],
    }

    def compile(job):
        part, source = job
        to = folder / (part[:4] + source.stem + ".o")
        run("arm-none-eabi-gcc", *flags, "-c", source, "-o", to)
        return part, to

    objects = collections.defaultdict(list)
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        for part, to in pool.map(compile, [(part, f) for part, files in parts.items() for f in files]):
            objects[part].append(to)
    return objects


def symbols(*files):
    found = []
    for line in run("arm-none-eabi-nm", "-S", *files).splitlines():
        p = line.split()
        if len(p) == 4:
            found.append((p[3], int(p[1], 16), "RAM" if p[2] in "bB" else "code"))
    return found


def link(to, objects, wanted):
    run("arm-none-eabi-gcc", "-mcpu=cortex-m3", "-mthumb", "-nostartfiles", "-Wl,--gc-sections,--no-warn-rwx-segments,-Ttext=0x1000,-e," + wanted[0],
        *("-Wl,-u," + w for w in wanted), *(o for part in objects.values() for o in part), "-o", to)


def sizes(folder, objects):
    owners = {(name, size): part for part, files in objects.items() for name, size, _ in symbols(*files)}
    for title, wanted in (("TLS 1.2 today", OLD + RECORDS), ("TLS 1.3 alone", NEW + RECORDS), ("both", OLD + NEW + RECORDS),
                          ("TLS 1.3 alone, client and server", NEW + SERVER + RECORDS)):
        elf = folder / "size.elf"
        link(elf, objects, wanted)
        total = collections.defaultdict(collections.Counter)
        for name, size, kind in symbols(elf):
            total[owners.get((name, size), "C library")][kind] += size
        total.pop("test", None)
        total.pop("C library", None)
        print("\n%-28s %8s %8s" % (title, "code", "RAM"))
        for part, n in sorted(total.items(), key=lambda p: -p[1]["code"]):
            print("  %-26s %8d %8d" % (part, n["code"], n["RAM"]))
        print("  %-26s %8d %8d" % ("all", *(sum(n[k] for n in total.values()) for k in ("code", "RAM"))))


def sha256_block(state, block):
    rotate = lambda x, n: (x >> n | x << 32 - n) & 0xFFFFFFFF
    w = list(struct.unpack(">16I", block))
    for i in range(16, 64):
        a, b = w[i - 15], w[i - 2]
        w.append(w[i - 16] + (rotate(a, 7) ^ rotate(a, 18) ^ a >> 3) + w[i - 7] + (rotate(b, 17) ^ rotate(b, 19) ^ b >> 10) & 0xFFFFFFFF)
    a, b, c, d, e, f, g, h = state
    for i in range(64):
        x = h + (rotate(e, 6) ^ rotate(e, 11) ^ rotate(e, 25)) + (e & f ^ ~e & g) + K[i] + w[i]
        y = (rotate(a, 2) ^ rotate(a, 13) ^ rotate(a, 22)) + (a & b ^ a & c ^ b & c)
        a, b, c, d, e, f, g, h = x + y & 0xFFFFFFFF, a, b, c, d + x & 0xFFFFFFFF, e, f, g
    return [p + q & 0xFFFFFFFF for p, q in zip(state, (a, b, c, d, e, f, g, h))]


def constants():  # of SHA-256: the cube roots of the first 64 primes
    primes = [n for n in range(2, 312) if all(n % k for k in range(2, n))]
    for p in primes:
        x, low, high = p << 96, 0, 1 << 36
        while low < high:
            middle = (low + high + 1) // 2
            low, high = (middle, high) if middle ** 3 <= x else (low, middle - 1)
        yield low & 0xFFFFFFFF


K = list(constants())


class Chip:
    def __init__(c, elf):
        c.at = {p[2]: int(p[0], 16) for p in (l.split() for l in run("arm-none-eabi-nm", elf).splitlines()) if len(p) == 3}
        c.cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        c.cpu.mem_map(0, 0x80000)
        c.cpu.mem_map(ROM, 0x10000)
        image = elf.with_suffix(".bin")
        run("arm-none-eabi-objcopy", "-O", "binary", elf, image)
        c.cpu.mem_write(0x1000, image.read_bytes())
        c.cpu.mem_write(SHA256_BLOCKS, b"\x70\x47")  # bx lr
        c.count, c.rom, c.slice, c.longest, c.known = 0, 0, 0, 0, {}
        c.cpu.hook_add(UC_HOOK_BLOCK, c.block)

    def block(c, cpu, address, size, data):
        if address not in c.known:
            code, n, at = bytes(cpu.mem_read(address, size)), 0, 0
            while at < size:
                at += 4 if code[at + 1] >> 3 in (0x1D, 0x1E, 0x1F) else 2
                n += 1
            c.known[address] = n
        c.count += c.known[address]
        c.slice += c.known[address]
        if address == SHA256_BLOCKS:
            state, data, blocks = (cpu.reg_read(r) for r in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2))
            values = struct.unpack("<8I", cpu.mem_read(state, 32))
            for i in range(blocks):
                values = sha256_block(values, bytes(cpu.mem_read(data + 64 * i, 64)))
            cpu.mem_write(state, struct.pack("<8I", *values))
            c.rom += blocks * SHA256_CYCLES
            c.slice += blocks * SHA256_CYCLES / CPI
        elif address == c.at["side_pause"]:
            c.longest, c.slice = max(c.longest, c.slice), 0

    def put(c, name, data):
        c.cpu.mem_write(c.at[name], data)

    def get(c, name, n):
        return bytes(c.cpu.mem_read(c.at[name], n))

    def number(c, name):
        return int.from_bytes(c.get(name, 4), "little")

    def stack(c):
        return len(bytes(c.cpu.mem_read(STACK - 0x8000, 0x8000)).lstrip(b"\xa5"))

    def call(c, name, *args):
        for i, x in enumerate(args):
            c.cpu.reg_write(UC_ARM_REG_R0 + i, x)
        c.cpu.reg_write(UC_ARM_REG_SP, STACK)
        c.cpu.reg_write(UC_ARM_REG_LR, 0x7F801)
        c.count = c.rom = c.slice = c.longest = 0
        c.cpu.emu_start(c.at[name] | 1, 0x7F800)
        assert c.cpu.reg_read(UC_ARM_REG_PC) == 0x7F800, name
        c.longest = max(c.longest, c.slice)
        return c.cpu.reg_read(UC_ARM_REG_R0)


def steps(elf, title, files, ca, suite, retry):
    c = Chip(elf)
    name, key = (bytes.fromhex(x) for x in ca.root().split())
    c.put("chip_peer", NAME.encode() + b"\0")
    c.put("chip_root_name", name)
    c.put("chip_root", key)
    c.put("chip_root_bytes", struct.pack("<I", len(key)))
    print("\n%-34s %10s %10s %10s %12s %8s" % (title, "million", "ROM, ms", "about ms", "longest, ms", "stack"))

    total, now = [0, 0], int(time.time())

    def told(what, longest):
        stack = c.stack()
        assert stack < WORK_STACK, "%s: %d bytes of stack" % (what, stack)
        ms = (c.count * CPI + c.rom) / MHZ / 1000
        total[0] += c.count
        total[1] += ms
        print("  %-32s %10.2f %10.1f %10.0f %12.0f %8d" % (what, c.count / 1e6, c.rom / MHZ / 1000, ms, longest * CPI / MHZ / 1000, stack))

    def all_steps():
        print("  %-32s %10.2f %10s %10.0f" % ("all", total[0] / 1e6, "", total[1]))

    def do(what, call, *args):
        c.cpu.mem_write(STACK - 0x8000, b"\xa5" * 0x8000)
        c.call(call, *args)
        told(what, c.longest)
        state = c.call("chip_state")
        assert not state & 255, "%s: alert %d" % (what, state & 255)
        return state >> 8

    def take(what, level, message):
        c.put("chip_data", message)
        return do(what, "chip_take", level, len(message))

    sent = lambda: c.get("chip_sent", c.number("chip_sent_bytes"))
    do("ClientHello, makes a key", "chip_start", now)
    chain = [x.public_bytes(serialization.Encoding.DER) for x in x509.load_pem_x509_certificates(files[0].read_bytes())]
    s = Server(sent(), serialization.load_pem_private_key(files[1].read_bytes(), None), chain, suite)
    if retry:
        take("HelloRetryRequest, a new key", 0, s.retry([(43, b"\3\4"), (51, number(P256, 2))]))
        s.again(sent())
    take("ServerHello, shared secret", 0, s.server_hello())
    take("EncryptedExtensions", 1, s.encrypted_extensions())
    take("Certificate, %d" % len(chain), 1, s.certificate())
    take("CertificateVerify", 1, s.verify())
    assert take("Finished", 1, s.finished())
    all_steps()

    s.add(sent())
    ticket = message(4, number(7200, 4) + bytes(4) + vector(b"n", 1) + vector(bytes(200), 2) + bytes(2))
    c.put("chip_data", ticket)
    print("%s, old session" % title)
    do("NewSessionTicket", "chip_later_take", now, len(ticket))
    total[:] = 0, 0
    do("ClientHello, makes a key", "chip_start", now)
    s = Server(sent(), s.key, chain, suite, s.resumption(b"n"))
    take("ServerHello, shared secret", 0, s.server_hello(more=[(41, b"\0\0")]))
    take("EncryptedExtensions", 1, s.encrypted_extensions())
    assert take("Finished", 1, s.finished())
    all_steps()


def serve_steps(elf, title, files, suite, groups):
    """The server, with a client of hs_serve.py: each call, and then the same with the session of the first"""
    c = Chip(elf)
    secret, chain = identity(files)
    c.put("chip_key", secret)
    c.put("chip_chain", b"".join(vector(x, 2) for x in chain))
    c.put("chip_identity", struct.pack("<II", c.at["chip_chain"], sum(2 + len(x) for x in chain)))
    print("\n%-34s %10s %10s %10s %12s %8s" % (title, "million", "ROM, ms", "about ms", "longest, ms", "stack"))
    now, ticket = int(time.time()), None

    def take(what, level, message):
        c.put("chip_data", message)
        c.cpu.mem_write(STACK - 0x8000, b"\xa5" * 0x8000)
        c.call("chip_serve_take", level, len(message))
        ms, stack = (c.count * CPI + c.rom) / MHZ / 1000, c.stack()
        assert stack < WORK_STACK, "%s: %d bytes of stack" % (what, stack)
        print("  %-32s %10.2f %10.1f %10.0f %12.0f %8d" % (what, c.count / 1e6, c.rom / MHZ / 1000, ms, c.longest * CPI / MHZ / 1000, stack))
        state = c.call("chip_serve_state")
        assert not state & 255, "%s: alert %d" % (what, state & 255)
        return c.get("chip_sent", c.number("chip_sent_bytes")), ms, state >> 8

    for name in "", ", old session":
        c.call("chip_serve_start", now)
        client, total = Client(), 0
        flight, ms, _ = take("ClientHello" + name, 0, client.hello(suites=(suite,), groups=groups, ticket=ticket))
        total += ms
        if client.take(flight) == ["retry"]:
            flight, ms, _ = take("second ClientHello", 0, client.hello(suites=(suite,), groups=(client.group,), ticket=ticket))
            total += ms
            client.take(flight)
        sent, ms, done = take("Finished", 1, client.finished())
        assert done
        print("  %-32s %10s %10s %10.0f" % ("all", "", "", total + ms))
        ticket = client.tickets(sent)[0]


# Cycles for each instruction: to check a P-256 signature took 63 ms on a board (docs/protocols.md), and 1.97 million here, when it
# had no pauses
CPI = 63000 * MHZ / 1.97e6

if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        objects = compile_all(folder)
        sizes(folder, objects)
        elf = folder / "steps.elf"
        link(elf, objects, ["chip_start", "chip_take", "chip_later_take", "chip_state", "chip_serve_start", "chip_serve_take", "chip_serve_state"])
        ca, rsa = Authority(folder, "root", "P-256"), Authority(folder, "rsa", "rsa4096")
        steps(elf, "X25519, P-256", ca.server(), ca, 0x1301, False)
        steps(elf, "HelloRetryRequest, P-256, SHA-384", ca.server(intermediate="P-384"), ca, 0x1302, True)
        steps(elf, "X25519, RSA-2048 by RSA-4096", rsa.server("rsa2048", intermediate="rsa2048"), rsa, 0x1303, False)
        serve_steps(elf, "server: X25519, its chain of 2", ca.server(intermediate="P-256"), 0x1303, (X25519,))
        serve_steps(elf, "server: after a retry P-256, SHA-384", ca.server(), 0x1302, (P384, P256))
