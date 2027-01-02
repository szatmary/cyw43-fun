"""A station for tests/virtual_native.py: firmware/wifi and firmware/ip compiled for this PC, on the air of radio.py. Less than a
virtual board, which has all of the chip and the Pico: no wmac.c, no sockets, no DHCP. Everything runs in the loop of the air."""
import asyncio, collections, ctypes, hashlib, hmac, os, pathlib, shutil, socket, subprocess, time
from ctypes import CFUNCTYPE, POINTER, c_bool, c_char_p, c_int, c_uint8, c_uint16, c_uint32, c_void_p, string_at
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from access_point import network_key
from cipher import HEAD, HIDDEN, NUMBER, Wrong, ccmp_open, ccmp_seal
from network import MASK, ROUTER, number
from radio import AGAIN, ANSWER, BUFFER, FRAME, HEADER, MAGIC, TUNE

ROOT = pathlib.Path(__file__).resolve().parents[2]
TRIES, OPEN_FROM, AROUND = 8, 80, 12  # of wmac.c. The MAC opens frames of OPEN_FROM bytes and more, with 12 that are not in them here


class Python(ctypes.Structure):
    _fields_ = [("us", CFUNCTYPE(c_uint32)), ("tune", CFUNCTYPE(None, c_uint32)), ("send", CFUNCTYPE(None, c_void_p, c_uint32)),
                ("key", CFUNCTYPE(None, c_uint32, c_void_p, c_uint32)), ("key_to_send", CFUNCTYPE(None, c_uint32)), ("link", CFUNCTYPE(None, c_bool)),
                ("packet", CFUNCTYPE(None, c_void_p, c_uint32)),
                ("hmac", CFUNCTYPE(None, c_void_p, c_uint32, c_void_p, c_uint32, c_void_p)),
                ("aes", CFUNCTYPE(None, c_void_p, c_void_p, c_bool))]


OUT = CFUNCTYPE(None, c_void_p, c_uint32)


class Host(ctypes.Structure):  # host_t of tests/tcpip/endpoint.h
    _fields_ = [("ip", c_uint32), ("mask", c_uint32), ("gateway", c_uint32), ("seed", c_uint32), ("first_number", c_uint32),
                ("mac", c_uint8 * 6), ("out", OUT)]


class Endpoint(ctypes.Structure):  # endpoint_t
    _fields_ = [("start", CFUNCTYPE(None, POINTER(Host))), ("input", CFUNCTYPE(None, c_char_p, c_uint32, c_uint32)),
                ("round", CFUNCTYPE(None, c_uint32)), ("listen", CFUNCTYPE(c_int, c_uint16)), ("accept", CFUNCTYPE(c_int, c_int)),
                ("connect", CFUNCTYPE(c_int, c_uint32, c_uint16, c_uint16)),
                ("send", CFUNCTYPE(c_uint32, c_int, c_char_p, c_uint32)), ("recv", CFUNCTYPE(c_uint32, c_int, c_char_p, c_uint32)),
                ("ended", CFUNCTYPE(c_bool, c_int)), ("end", CFUNCTYPE(None, c_int)), ("close", CFUNCTYPE(None, c_int)),
                ("condition", CFUNCTYPE(c_int, c_int)), ("in_use", CFUNCTYPE(c_int)), ("counts", c_void_p)]


CONNECTING, CONNECTED, FAILED = 1, 2, 3


def build(folder):
    header = pathlib.Path(folder, "cyw_chip.h")
    header.write_text("#include <stdio.h>\n#include <stdint.h>\nuint32_t cyw_time_us(void);\n")
    library = os.path.join(folder, "station.so")
    subprocess.run(["cc", "-std=gnu11", "-g", "-O1", "-shared", "-fPIC", "-Wall", "-Werror", "-DCYW_NET_BARE=1", "-DWPA_OF_TEST",
                    "-DMAC_AES_OF_TEST", "-Wno-unused", "-I", os.environ["MICRO_ECC_PATH"], "-I", ROOT / "firmware/crypto", "-DTIP_ASKERS=2", "-I", folder, "-I", ROOT / "firmware/radio", "-I", ROOT / "firmware/wifi",
                    "-I", ROOT / "firmware/ip", ROOT / "tests/virtual/station.c", ROOT / "tests/virtual/off_chip.c", ROOT / "tests/tcpip/tip_endpoint.c",
                    *(ROOT / f"firmware/wifi/{f}.c" for f in ("join", "roam", "parts", "wpa", "wpa_parts", "wpa_key", "ccmp", "tkip", "cmac", "kdf", "kept", "protect",
                                                            "query", "sae", "sae_curve", "sae_join", "sae_work")),
                    *(ROOT / f"firmware/crypto/{f}.c" for f in ("ecc", "sha256", "monocypher")), ROOT / "tests/sha256_blocks.c", *(ROOT / "firmware/ip").glob("*.c"),
                    "-o", library], check=True)
    return library


class Station:
    def __init__(s, loop, folder, library, index, name, password, finished=True):
        """finished: it gets the key of WPA2 in place of the password"""
        s.loop, s.address, s.ip = loop, bytes([2, 0x11, 0x22, 0x33, 0x44, index]), "192.0.2.%d" % (100 + index)
        s.up, s.links, s.channel, s.number, s.frames, s.waits = False, 0, 0, 0, collections.deque(), None
        s.keys, s.opens, s.seals, s.sequence = [(bytes(16), 0)] * 2, 0, 0, None  # the second key: the one before, see mac.h
        s.count = collections.Counter()
        own = shutil.copy(library, os.path.join(folder, "station%d.so" % index))  # the same file would be loaded only once
        s.c = ctypes.CDLL(own)
        s.path, s.air = os.path.join(folder, "station%d" % index), os.path.join(folder, "air")
        s.s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        for option in socket.SO_RCVBUF, socket.SO_SNDBUF:
            s.s.setsockopt(socket.SOL_SOCKET, option, BUFFER)
        s.s.setblocking(False)
        s.s.bind(s.path)
        loop.add_reader(s.s, s.receive)
        kinds = dict(Python._fields_)
        s.python = Python(*(kinds[n](getattr(s, "c_" + n)) for n in kinds))
        s.ip_stack = Endpoint.in_dll(s.c, "endpoint")
        s.host = Host(number(s.ip), number(MASK), number(ROUTER), index + 1, 0, (c_uint8 * 6)(*s.address),
                      OUT(lambda at, n: s.c.station_send(string_at(at, n), n)))
        s.ip_stack.start(s.host)
        s.c.station_start(ctypes.byref(s.python), s.address, hashlib.sha256(b"%d" % index).digest(), name,
                          network_key(name, password).hex().encode() if finished else password)
        s.step()

    def step(s):
        s.c.join_step()
        s.ip_stack.round(s.ms())
        s.timer = s.loop.call_later(0.002, s.step)

    def start_again(s, name, password):
        s.c.station_join(name, password)

    def close(s):
        s.timer.cancel()
        s.loop.remove_reader(s.s)
        s.message(TUNE, channel=0)
        s.s.close()

    def ms(s):
        return int(time.monotonic() * 1000) & 0xffffffff

    # ---- for the C code

    def c_us(s):
        return int(time.monotonic() * 1e6) & 0xffffffff

    def c_tune(s, channel):
        s.channel, s.waits = channel, None
        s.frames.clear()
        s.message(TUNE)

    def c_send(s, at, n):
        f = string_at(at, n)
        s.count[f[0]] += 1
        if f[0] & 0x0c and f[1] & HIDDEN:  # the MAC encrypts, with the number that is there
            h = f[HEAD:HEAD + NUMBER]
            f = ccmp_seal(s.keys[s.seals][0], f[:HEAD], int.from_bytes(h[:2] + h[4:], "little"), f[HEAD + NUMBER:-8])
        s.frames.append([f, 0])
        s.next()

    def c_key(s, which, at, number):
        s.keys[which] = string_at(at, 16), number
        s.opens = 0

    def c_key_to_send(s, which):
        s.seals = which

    def c_link(s, up):
        s.up = up
        s.links += up

    @property
    def joins(s):
        """How often it got keys from an access point. At the same one again its network is not lost: `links` counts that"""
        return ctypes.c_uint32.in_dll(s.c, "join_times").value

    def c_packet(s, at, n):
        s.ip_stack.input(string_at(at, n), n, s.ms())

    def c_hmac(s, key, n, at, size, out):
        ctypes.memmove(out, hmac.new(string_at(key, n), string_at(at, size), hashlib.sha1).digest(), 20)

    def c_aes(s, key, block, back):
        c = Cipher(algorithms.AES(string_at(key, 16)), modes.ECB())
        ctypes.memmove(block, (c.decryptor() if back else c.encryptor()).update(string_at(block, 16)), 16)

    # ---- the air

    def message(s, kind, data=b"", number=0, acknowledged=0, channel=None):
        s.s.sendto(HEADER.pack(MAGIC, kind, s.channel if channel is None else channel, 10, 24, time.monotonic_ns() // 1000, number,
                               len(data), acknowledged, 0, s.address) + data, s.air)

    def next(s):
        while s.waits is None and s.frames:
            entry = s.frames[0]
            if entry[1] == TRIES:
                s.count["given up"] += 1
                s.frames.popleft()
                continue
            f = entry[0] if not entry[1] else entry[0][:1] + bytes([entry[0][1] | AGAIN]) + entry[0][2:]
            entry[1] += 1
            s.number += 1
            s.waits = s.number
            s.message(FRAME, f, s.number)

    def receive(s):
        while True:
            try:
                m = s.s.recv(4096)
            except BlockingIOError:
                return
            _, kind, _, _, _, _, number, _, acknowledged, _, _ = HEADER.unpack_from(m)
            f = m[HEADER.size:]
            if kind == ANSWER and number == s.waits:
                s.waits = None
                if acknowledged:
                    s.frames.popleft()
                s.next()
            elif kind == FRAME and (f[4] & 1 or f[4:10] == s.address):
                again = f[1] & AGAIN and f[22:24] == s.sequence
                opened = s.open(f) if f[0] & 0x0c and f[1] & HIDDEN and not f[4] & 1 and len(f) + AROUND >= OPEN_FROM else (f, 0)
                if not f[4] & 1:
                    s.message(ANSWER, number=number, acknowledged=opened is not None)
                    if opened:
                        s.sequence = f[22:24]
                s.count["twice"] += bool(again)
                if opened and not again:
                    s.c.station_frame(opened[0], len(opened[0]), opened[1])

    def open(s, f):
        """As the MAC does. None = the proof is wrong, then it does not acknowledge"""
        key, number = s.keys[s.opens]
        try:
            return f[:HEAD + NUMBER] + ccmp_open(key, f) + bytes(8), number
        except Wrong:
            s.opens ^= bool(s.keys[1][1])
            s.count["wrong"] += 1
            return None

    # ---- connections, for tests

    async def until(s, what, limit_s=10):
        end = time.monotonic() + limit_s
        while not (answer := what()):
            if time.monotonic() > end:
                raise TimeoutError
            await asyncio.sleep(0.002)
        return answer

    async def connect(s, ip, port, from_port):
        i = s.ip_stack.connect(number(ip), from_port, port)
        assert i >= 0
        await s.until(lambda: s.ip_stack.condition(i) != CONNECTING, 30)
        return i

    async def send(s, i, data):
        while data:
            n = s.ip_stack.send(i, data, len(data))
            data = data[n:]
            await asyncio.sleep(0 if n else 0.001)

    async def receive_all(s, i, size, limit_s=60):
        """Until so many bytes or the end"""
        got, b, end = bytearray(), ctypes.create_string_buffer(16384), time.monotonic() + limit_s
        while len(got) < size and not s.ip_stack.ended(i):
            n = s.ip_stack.recv(i, b, 16384)
            got += b.raw[:n]
            if time.monotonic() > end or s.ip_stack.condition(i) == FAILED:
                break
            if not n:
                await asyncio.sleep(0.001)
        return bytes(got)
