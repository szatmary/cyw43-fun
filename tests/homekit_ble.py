"""HomeKit over Bluetooth LE against a controller of its own over Bumble, without a board: see bt_pairing.py, whose
emulator runs the chip program. This file also does what the Pico does.

pip install unicorn bumble cryptography, then
    cmake -B build -S examples -DCYW_GUARD=ON -DCYW_BT_HOMEKIT=ON && cmake --build build --target homekit_ble_board
    python tests/homekit_ble.py build [case ...]
"""

import asyncio
import ctypes
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
import traceback

from bumble import att, hci
from bumble.core import UUID
from bumble.device import Peer

from bt_pairing import ADDRESS, ARGUMENT, CONNECTED, DISCONNECTED, Chip, World
from homekit_ble_controller import Link, Status, broadcast, parse_air, regular, resume, session_of
from homekit_controller import Controller, Refused, add_pairing, list_pairings, remove_pairing

ROOT = Path(__file__).resolve().parents[1]
CODE = "482-17-593"
LAMP, LEVEL, HUE, TEMPERATURE = range(4)  # accessory.h
ON, BRIGHTNESS, NAME, TEMPERATURE_NOW = (0x43, 0x25), (0x43, 0x08), (0x3E, 0x23), (0x8A, 0x11)
SERVICE_NUMBER = UUID("E604E95D-A759-4817-87D3-AA005083A0D1")
NUMBER = UUID("DC46F0FE-81D2-4616-B5D9-6ABDD796939A")
BASE = UUID("00000000-0000-1000-8000-0026BB765291").to_bytes()[:12]  # of all of Apple's
SLOT, PART, RANDOM = 9, 544, 32
WRITTEN, IDENTIFY, PAIRED, STORE = range(1, 5)


def build_native():
    """The table as the Pico gives it to the chip, and SHA-256, which the chip has in its ROM."""
    with tempfile.TemporaryDirectory() as folder:
        homekit, program = ROOT / "addons/homekit", Path(folder) / "table"
        flags = ["-DHK_BLE=1", f"-I{homekit}", f"-I{ROOT / 'tests/homekit'}", f"-I{ROOT / 'tests/mock'}"]
        subprocess.run(["cc", *flags, ROOT / "tests/homekit/table.c", homekit / "homekit_table.c", "-o", program], check=True)
        library = Path(folder) / "sha256.so"
        crypto = ROOT / "firmware/crypto"
        flags = ["-shared", "-fPIC", f"-I{crypto}"]
        subprocess.run(["cc", *flags, ROOT / "tests/sha256_blocks.c", "-o", library], check=True)
        return subprocess.check_output([program]), ctypes.CDLL(library).sha256_blocks


class Accessory(Chip):
    """The chip, with what addons/bluetooth/homekit.c does on the Pico"""

    table, sha256_blocks = build_native()

    def __init__(self, folder, link, store):
        super().__init__(folder, link)
        self.replace(self.at["sha256_blocks"], self.rom_sha256)
        self.store, self.news, self.saves, self.store_bytes = store, [], 0, None

    def rom_sha256(self, state, data, blocks, _):
        s = ctypes.create_string_buffer(bytes(self.cpu.mem_read(state, 32)), 32)
        type(self).sha256_blocks(s, bytes(self.cpu.mem_read(data, 64 * blocks)), blocks)
        self.cpu.mem_write(state, s.raw)

    async def rounds(self):
        while True:
            self.call("bt_loop")
            self.packets()
            while e := self.message(0):
                self.events.append(struct.unpack("<4B6s2BI", e))
            if self.store_bytes and (m := self.message(SLOT)):
                number, kind, is_float, value = struct.unpack("<HB?4s", m)
                if kind == STORE:
                    self.save()
                else:
                    self.news.append((kind, number, struct.unpack("<f" if is_float else "<i", value)[0]))
            await asyncio.sleep(0.0005)

    def save(self):
        data = b""
        while len(data) < self.store_bytes:
            number = self.call("bt_homekit_store", len(data), ARGUMENT)
            data += self.cpu.mem_read(ARGUMENT, PART)
        self.store = bytes(data[: self.store_bytes])
        self.call("bt_homekit_saved", number, 0)
        self.saves += 1

    async def start(self):
        setup = struct.pack("<32sI6s3B3x", b"test", 0, bytes.fromhex(ADDRESS.replace(":", "")), 0, 0, 0)
        assert self.call("bt_begin", setup) == 0
        self.task = asyncio.create_task(self.run())
        while not self.r32(self.at["bt_working"]):
            await asyncio.sleep(0.01)
        # The chip knows how long both are
        size = len(self.table)
        while self.call("bt_homekit_part", size, 1, bytes(PART)) == 0:
            size += 1
        whole = self.table + (self.store or bytes(size - len(self.table)))
        assert len(whole) == size
        for at in range(0, size, PART):
            part = whole[at : at + PART]
            assert self.call("bt_homekit_part", at, len(part), part.ljust(PART, b"\0")) == 0
        slot = self.call("bt_homekit_begin", os.urandom(RANDOM))
        assert slot == SLOT, slot
        self.store_bytes = size - len(self.table)

    def set(self, number, value):
        bits = struct.unpack("<i", struct.pack("<f", value))[0] if isinstance(value, float) else value
        assert self.call("bt_homekit_set", number, bits, isinstance(value, float)) == 0

    def take(self):
        news, self.news = self.news, []
        return news


class Gatt:
    """The characteristics for Link(), whose calls come from another thread"""

    def __init__(self, c, long_writes):
        self.c, self.peer, self.long_writes = c, Peer(c), long_writes
        self.loop = asyncio.get_running_loop()
        self.numbers, self.by_iid = {}, {}

    async def discover(self):
        await self.peer.request_mtu(517)
        for s in await self.peer.discover_services():
            kind = short(s.uuid)
            if kind is None:
                continue
            service = None
            for x in await s.discover_characteristics():
                if x.uuid == SERVICE_NUMBER:
                    service = struct.unpack("<H", await x.read_value())[0]
                    continue
                d = next(d for d in await x.discover_descriptors() if d.type == NUMBER)
                iid = struct.unpack("<H", await d.read_value())[0]
                self.numbers.setdefault((kind, short(x.uuid)), (service, iid))
                self.by_iid[iid] = x

    def wait(self, what):
        return asyncio.run_coroutine_threadsafe(what, self.loop).result(30)

    def read(self, iid):
        return self.wait(self.by_iid[iid].read_value())

    def write(self, iid, data):
        self.wait(self.write_long(iid, data) if len(data) > self.c.att_mtu - 3 else self.by_iid[iid].write_value(data, True))

    async def write_long(self, iid, data):
        client, step = self.c.gatt_client, self.c.att_mtu - 5
        for i in range(0, len(data), step):
            r = await client.send_request(att.ATT_Prepare_Write_Request(
                attribute_handle=self.by_iid[iid].handle, value_offset=i, part_attribute_value=data[i : i + step]))
            assert r.op_code == att.Opcode.ATT_PREPARE_WRITE_RESPONSE, r
        r = await client.send_request(att.ATT_Execute_Write_Request(flags=1))
        assert r.op_code == att.Opcode.ATT_EXECUTE_WRITE_RESPONSE, r

    async def subscribe(self, iid):
        got = asyncio.Queue()
        await self.by_iid[iid].subscribe(got.put_nowait, prefer_notify=False)
        return got


def short(uuid):
    """Apple's number in a UUID, None = none"""
    data = uuid.to_bytes(force_128=True)
    return struct.unpack("<I", data[12:])[0] if data[:12] == BASE else None


class Home(World):
    started = None  # the accessory, once a case has made one

    async def accessory(self, store=b""):
        self.started = Accessory(self.folder, self.link, store)
        await self.started.start()
        return self.started

    async def restart(self):
        self.started.stop()
        return await self.accessory(self.started.store)

    async def connect(self, long_writes=False):
        if not hasattr(self, "phone"):
            self.phone = await self.peer()
        c = await self.phone.connect(hci.Address(ADDRESS, hci.Address.PUBLIC_DEVICE_ADDRESS), timeout=5)
        await self.started.event(CONNECTED)
        gatt = Gatt(c, long_writes)
        await gatt.discover()
        link = Link(gatt, gatt.numbers, 512 if long_writes else c.att_mtu - 3)
        link.iid = lambda name: gatt.numbers[name][1]
        return link

    async def disconnect(self, link):
        await link.gatt.c.disconnect()
        await self.started.event(DISCONNECTED)

    async def air(self, fits=lambda a: True, seconds=5):
        """The next advertisement that fits"""
        got = asyncio.Queue()
        if not hasattr(self, "phone"):
            self.phone = await self.peer()
        listener = lambda a: got.put_nowait(a.data_bytes)
        self.phone.on("advertisement", listener)
        await self.phone.start_scanning(active=False, filter_duplicates=False)
        try:
            async with asyncio.timeout(seconds):
                while not fits(data := await got.get()):
                    pass
            return data
        finally:
            await self.phone.stop_scanning()
            self.phone.remove_listener("advertisement", listener)


def timed(name, call, *arguments):
    start = time.monotonic()
    result = call(*arguments)
    print(f"   {name}: {time.monotonic() - start:.1f} s in the emulator", flush=True)
    return result


async def paired(w, long_writes=False):
    chip = await w.accessory()
    c, owner = await w.connect(long_writes), Controller()
    await asyncio.to_thread(timed, "pair-setup", owner.pair, c, CODE)
    await asyncio.to_thread(timed, "pair-verify", owner.verify, c)
    assert chip.take() == [(PAIRED, 0, 1)]
    return chip, c, owner


async def pair(w):
    chip, c, owner = await paired(w)
    assert await asyncio.to_thread(c.read, c.iid(NAME)) == b"Test lamp"
    await w.disconnect(c)
    chip = await w.restart()
    assert chip.call("bt_homekit_paired") & 0xFF == 1
    c = await w.connect()
    try:
        await asyncio.to_thread(Controller().pair, c, CODE)
        assert False, "paired twice"
    except Refused as e:
        assert e.args == (6,)
    await asyncio.to_thread(owner.verify, c)
    await asyncio.to_thread(c.read, c.iid(ON))
    print("   stack of BTstack left:", struct.unpack("<6I", chip.cpu.mem_read(chip.at["bt_health"], 24))[5])


async def table(w):
    chip = await w.accessory()
    c = await w.connect()
    numbers = [n for s, i in c.numbers.values() for n in (s, i)]
    assert max(numbers) == len(set(numbers)), numbers
    for iid in c.gatt.by_iid:
        await asyncio.to_thread(c.signature, iid)


async def values(w):
    chip, c, owner = await paired(w)
    ask = asyncio.to_thread
    await ask(c.write, c.iid(ON), b"\1")
    await ask(c.write, c.iid(BRIGHTNESS), struct.pack("<i", 70))
    await asyncio.sleep(0.05)
    assert chip.take() == [(WRITTEN, LAMP, 1), (WRITTEN, LEVEL, 70)]
    chip.set(TEMPERATURE, 21.5)
    assert await ask(c.read, c.iid(TEMPERATURE_NOW)) == struct.pack("<f", 21.5)
    got = await c.gatt.subscribe(c.iid(BRIGHTNESS))
    for value in 71, 72, 73:
        chip.set(LEVEL, value)
        assert await asyncio.wait_for(got.get(), 2) == b""
        assert await ask(c.read, c.iid(BRIGHTNESS)) == struct.pack("<i", value)
        await asyncio.sleep(0.05)
    await ask(c.write, c.iid(BRIGHTNESS), struct.pack("<i", 74))
    await asyncio.sleep(0.1)
    assert got.empty()


async def long_values(w):
    chip, c, owner = await paired(w, long_writes=True)
    others = [Controller(f"{i:036}".encode()) for i in range(15)]
    for o in others:
        await asyncio.to_thread(add_pairing, c, o)
    assert len(await asyncio.to_thread(list_pairings, c)) == 16  # 1184 bytes, in parts of 512
    await asyncio.to_thread(remove_pairing, c, others[7].name)
    assert len(await asyncio.to_thread(list_pairings, c)) == 15
    print("   saved", chip.saves, "times")


async def resumed(w):
    chip, c, owner = await paired(w)
    session = session_of(c.shared)
    for _ in range(3):
        shared = c.shared
        await w.disconnect(c)
        c = await w.connect()
        session = await asyncio.to_thread(timed, "pair-resume", resume, c, shared, session)
        await asyncio.to_thread(c.read, c.iid(ON))


async def refused(w):
    chip, c, owner = await paired(w)
    try:
        await c.gatt.by_iid[c.iid(ON)].write_value(bytes(20), True)
        assert False, "taken"
    except att.ATT_Error as e:
        assert e.error_code == 0x0E
    await chip.event(DISCONNECTED, 2)
    c = await w.connect()
    try:
        await asyncio.to_thread(c.read, c.iid(ON))
        assert False, "without encryption"
    except Status as e:
        assert e.args == (5,)
    await chip.event(DISCONNECTED, 12)  # nothing more happens


async def advertised(w):
    chip = await w.accessory()
    data = await w.air()
    t = regular(data)
    assert t["unpaired"] == 1 and t["category"] == 5 and parse_air(data)[1] == b"\6", t
    c, owner = await w.connect(), Controller()
    await asyncio.to_thread(owner.pair, c, CODE)
    await asyncio.to_thread(owner.verify, c)
    level = c.iid(BRIGHTNESS)
    t = await asyncio.to_thread(c.configure_protocol, (1, b""), (2, b""))
    key, state = t[4], struct.unpack("<H", t[1])[0]
    await asyncio.to_thread(c.configure, level, (1, b"\1\0"), (2, 1))
    await w.disconnect(c)
    data = await w.air()
    assert regular(data)["unpaired"] == 0 and regular(data)["state"] == state
    chip.set(LEVEL, 42)
    data = await w.air(lambda a: parse_air(a)[0xFF][2] == 0x11)
    assert broadcast(data, key, state + 1)[1:] == (level, struct.pack("<i", 42) + bytes(4))
    data = await w.air(lambda a: parse_air(a)[0xFF][2] == 6, 10)
    assert regular(data)["state"] == state + 1


CASES = {
    "table": table,
    "pair": pair,
    "values": values,
    "long values": long_values,
    "resume": resumed,
    "refused": refused,
    "advertisement": advertised,
}


async def main():
    failed = 0
    for name in sys.argv[2:] or CASES:
        w = Home(sys.argv[1])
        try:
            await asyncio.wait_for(CASES[name](w), 180)
            print("ok:", name, flush=True)
        except Exception as e:  # also those of Bumble
            failed += 1
            print("FAILED:", name, type(e).__name__, e, flush=True)
            traceback.print_exc()
        if w.started:
            w.started.stop()
    os._exit(failed > 0)  # tasks of Bumble are still there


if __name__ == "__main__":
    asyncio.run(main())
