"""Pairing, keys and GATT of addons/bluetooth against another implementation (Bumble), without a board.

The compiled chip program runs in an emulator. Its packet rings lead to a simulated Bluetooth controller,
on whose simulated radio Bumble is the other side.

pip install unicorn bumble, then
    cmake -B build -S tests/wifi_bt -DPICO_BOARD=pico_w -DALONE=ON && cmake --build build
    python tests/bt_pairing.py build [case ...]
"""

import asyncio
from errno import EINVAL
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import time
import traceback

from bumble import att, hci
from bumble.controller import Controller
from bumble.core import ProtocolError, UUID
from bumble.device import Device, Peer
from bumble.host import Host
from bumble.keys import MemoryKeyStore
from bumble.link import LocalLink
from bumble.pairing import PairingConfig, PairingDelegate
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from unicorn import Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_MCLASS, UC_MODE_THUMB
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_SP

ADDRESS = "02:AA:BB:CC:DD:01"
ROM_KEY, ROM_ENCRYPT = 0x80D84C, 0x80D320
BUFFER, CONTROL = 0x18000D68, 0x18000C7C
ARGUMENT, STOP = 0x70000, 0x78000
NOTHING, DISPLAY, YES_NO, KEYBOARD = range(4)
CONNECTED, DISCONNECTED, SHOW, COMPARE, ENTER, PAIRED, ENCRYPTED = range(1, 8)
CONFIRM, REJECT, PASSKEY, PAIR = range(4)
READ, WRITE, NO_RESPONSE, NOTIFY, INDICATE, SECRET, SAFE = (1 << i for i in range(7))
SERVICE = "6e400001-b5a3-f393-e0a9-e50e24dcca9e"


class Link(LocalLink):
    """Bumble's sends data from the random address, also if the connection has the public one"""

    def send_acl_data(self, sender, destination, transport, data):
        c = next(c for c in sender.le_connections.values() if c.peer_address == destination)
        receiver = self.find_le_controller(destination)
        if receiver:
            asyncio.get_running_loop().call_soon(receiver.on_link_acl_data, c.self_address, transport, data)


class Chip:
    """The program and what the Pico does with it"""

    def __init__(self, folder, link, keys=None, program="cyw_bt_chip"):
        base = Path(folder) / f"{program}_chip/{program}"
        symbols = subprocess.check_output(["arm-none-eabi-nm", base.with_suffix(".elf")], text=True)
        self.at = {k: int(a, 16) for a, k in re.findall(r"^([0-9a-f]+) \w (\S+)$", symbols, re.M)}
        self.cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        self.cpu.mem_map(0, 0x80000)
        self.cpu.mem_map(0x800000, 0x100000)
        self.cpu.mem_map(0x18000000, 0x1000)
        self.cpu.mem_map(0xE0000000, 0x10000)
        self.cpu.mem_write(0, base.with_suffix(".bin").read_bytes())
        for name, f in [("cyw_time_ms", self.ms), ("cyw_time_us", self.us)]:
            self.replace(self.at[name], f)
        self.replace(ROM_KEY, self.rom_key)
        self.replace(ROM_ENCRYPT, self.rom_encrypt)
        self.rings = self.at["bt_hci"]
        self.w32(BUFFER, self.rings)
        self.w32(CONTROL, 1 << 24 | 1 << 8)
        self.controller = Controller("chip", link=link, public_address=ADDRESS)
        self.controller.host = self
        self.started, self.skipped = time.monotonic(), 0
        self.events = []
        if keys:
            self.cpu.mem_write(self.at["bt_keys"], keys)

    # ---- Emulator

    def replace(self, address, f):
        self.cpu.mem_write(address, b"\x70\x47")  # bx lr

        def hook(cpu, at, size, data):
            r = f(*(cpu.reg_read(UC_ARM_REG_R0 + i) for i in range(4)))
            if r is not None:
                cpu.reg_write(UC_ARM_REG_R0, r & 0xFFFFFFFF)

        self.cpu.hook_add(UC_HOOK_CODE, hook, begin=address, end=address)

    def us(self, *_):
        return int((time.monotonic() - self.started + self.skipped) * 1e6)

    def ms(self, *_):
        return self.us() // 1000

    def rom_key(self, schedule, key, bits, _):
        self.cpu.mem_write(schedule, bytes(self.cpu.mem_read(key, bits // 8)))
        return 10

    def rom_encrypt(self, schedule, rounds, source, to):
        e = Cipher(algorithms.AES(bytes(self.cpu.mem_read(schedule, 16))), modes.ECB()).encryptor()
        self.cpu.mem_write(to, e.update(bytes(self.cpu.mem_read(source, 16))))

    def r32(self, address):
        return struct.unpack("<I", self.cpu.mem_read(address, 4))[0]

    def w32(self, address, value):
        self.cpu.mem_write(address, struct.pack("<I", value))

    def call(self, name, *args):
        for i, x in enumerate(args):
            if isinstance(x, bytes):
                self.cpu.mem_write(ARGUMENT, x)
                x = ARGUMENT
            self.cpu.reg_write(UC_ARM_REG_R0 + i, x)
        self.cpu.reg_write(UC_ARM_REG_SP, 0x6FF00)
        self.cpu.reg_write(UC_ARM_REG_LR, STOP | 1)
        self.cpu.emu_start(self.at[name] | 1, STOP)
        assert self.cpu.reg_read(UC_ARM_REG_PC) == STOP, name
        r = self.cpu.reg_read(UC_ARM_REG_R0)
        return r - (r >> 31 << 32)

    # ---- HCI packets

    def on_packet(self, packet):  # from the controller
        if os.environ.get("TRACE"):
            print("<", packet.hex())
        at, size = self.r32(self.rings + 0x2008), len(packet) - 1
        whole = struct.pack("<I", size | packet[0] << 24) + packet[1:] + bytes(-size % 4)
        room = (self.r32(self.rings + 0x200C) - at - 4) % 0x1000
        assert room >= len(whole), "the chip does not take its packets"
        for i, x in enumerate(whole):
            self.cpu.mem_write(self.rings + 0x1000 + (at + i) % 0x1000, bytes([x]))
        self.w32(self.rings + 0x2008, (at + len(whole)) % 0x1000)

    def packets(self):  # to the controller
        ring = bytes(self.cpu.mem_read(self.rings, 0x1000)) * 2
        out = self.r32(self.rings + 0x2004)
        while out != self.r32(self.rings + 0x2000):
            head = struct.unpack_from("<I", ring, out)[0]
            size = head & 0xFFFFFF
            packet = bytes([head >> 24]) + ring[out + 4 : out + 4 + size]
            out = (out + 4 + (size + 3) // 4 * 4) % 0x1000
            self.w32(self.rings + 0x2004, out)
            if os.environ.get("TRACE"):
                print(">", packet.hex())
            if packet[:3] == b"\1\1\xfc":  # of the vendor: sets the address
                assert packet[4:] == bytes.fromhex(ADDRESS.replace(":", ""))[::-1]
                self.on_packet(bytes.fromhex("040e040101fc00"))
            elif packet[:3] != b"\1\x35\x0c":  # number of completed packets: has no answer, unknown to Bumble
                self.controller.on_packet(packet)

    # ---- The Pico

    def message(self, slot):
        status = struct.unpack("<10I", self.cpu.mem_read(self.at["bt_status"] + 48 * slot, 40))
        out = self.r32(self.at["bt_control"] + 8 * slot)
        if status[1] == out:
            return None
        ring = bytes(self.cpu.mem_read(status[3], status[4])) * 2
        size = struct.unpack_from("<I", ring, out % status[4])[0]
        data = (ring * 2)[out % status[4] + 4 :][:size]
        self.w32(self.at["bt_control"] + 8 * slot, out + 4 + (size + 3) // 4 * 4)
        return data

    def send(self, slot, data):
        status = struct.unpack("<10I", self.cpu.mem_read(self.at["bt_status"] + 48 * slot, 40))
        at = self.at["bt_control"] + 8 * slot + 4
        count = self.r32(at)
        for i, x in enumerate(struct.pack("<I", len(data)) + data):
            self.cpu.mem_write(status[5] + (count + i) % status[6], bytes([x]))
        self.w32(at, count + 4 + (len(data) + 3) // 4 * 4)

    async def run(self):
        try:
            await self.rounds()
        except Exception as e:  # nobody waits for this task
            print("   the program has stopped:", type(e).__name__, e, "at", hex(self.cpu.reg_read(UC_ARM_REG_PC)))
            raise

    async def rounds(self):
        while True:
            self.call("bt_loop")
            self.packets()
            while e := self.message(0):
                self.events.append(struct.unpack("<4B6s2BI", e))
            await asyncio.sleep(0.001)

    async def event(self, kind, seconds=5):
        end = time.monotonic() + seconds
        while True:
            for i, e in enumerate(self.events):
                if e[0] == kind:
                    del self.events[: i + 1]
                    return e
            assert time.monotonic() < end, f"no event {kind}: {self.events}"
            await asyncio.sleep(0.002)

    async def start(self, io, need_passkey):
        setup = struct.pack("<32sI6s3B3x", b"cyw43-fun", 0, bytes.fromhex(ADDRESS.replace(":", "")), io, need_passkey, 0)
        assert self.call("bt_begin", setup) == 0
        self.task = asyncio.create_task(self.run())
        while not self.r32(self.at["bt_working"]):
            await asyncio.sleep(0.01)
            if self.task.done():
                self.task.result()
        if "test_table" in self.at:
            assert self.call("test_table") == 0
        self.slots = [
            self.call("bt_gatt_add", struct.pack("<16s16s2B3H", *(bytes.fromhex(u.replace("-", "")) for u in (SERVICE, uuid)),
                                                 16, 16, flags, size, queue))
            for uuid, flags, size, queue in [
                (SERVICE.replace("0001", "0002", 1), WRITE | NO_RESPONSE, 200, 512),
                (SERVICE.replace("0001", "0003", 1), READ | NOTIFY, 200, 512),
                (SERVICE.replace("0001", "0004", 1), READ | WRITE | (SAFE if io else SECRET), 32, 0),
            ]
        ]
        assert min(self.slots) > 0, self.slots
        self.call("bt_advertise", 1)

    def stop(self):
        self.task.cancel()
        self.controller.link.remove_controller(self.controller)

    def keys(self):  # as the Pico has them in its flash
        used = self.r32(self.at["bt_keys"] + 4)
        return bytes(4) + self.cpu.mem_read(self.at["bt_keys"] + 4, 4 + used)


class User(PairingDelegate):
    """Of the other side. `wrong`: types a wrong passkey, or says that the numbers differ"""

    def __init__(self, io, chip, wrong=False):
        super().__init__(io)
        self.chip, self.wrong, self.did = chip, wrong, None

    async def compare_numbers(self, number, digits):
        self.did = "compare"
        e = await self.chip.event(COMPARE)
        assert e[7] == number, "different numbers"
        self.chip.call("bt_answer", e[1], CONFIRM, 0)
        return not self.wrong

    async def get_number(self):
        self.did = "show"
        e = await self.chip.event(SHOW)
        return e[7] ^ self.wrong

    async def display_number(self, number, digits):
        self.did = "enter"

        async def type_it():
            e = await self.chip.event(ENTER)
            assert self.chip.call("bt_answer", e[1], PASSKEY, number ^ self.wrong) == 0

        self.typing = asyncio.create_task(type_it())


class World:
    def __init__(self, folder):
        self.folder, self.link = folder, Link()

    async def chip(self, io, need_passkey=None, keys=None, program="cyw_bt_chip"):
        c = Chip(self.folder, self.link, keys, program)
        await c.start(io, bool(io) if need_passkey is None else need_passkey)
        return c

    async def peer(self):
        host = Host()
        host.controller = Controller("peer", host_sink=host, link=self.link)
        d = Device("peer", hci.Address("C4:F2:17:1A:1D:BB"), host=host)
        d.keystore = MemoryKeyStore()
        await d.power_on()
        return d

    async def pair(self, chip, d, io, sc=True, wrong=False):
        user = User(io, chip, wrong)
        mitm = io != PairingDelegate.NO_OUTPUT_NO_INPUT
        d.pairing_config_factory = lambda _: PairingConfig(sc=sc, mitm=mitm, bonding=True, delegate=user)
        c = await d.connect(hci.Address(ADDRESS, hci.Address.PUBLIC_DEVICE_ADDRESS), timeout=5)
        await chip.event(CONNECTED)
        gone = asyncio.Event()
        c.on("disconnection", lambda reason: gone.set())
        try:
            await asyncio.wait_for(c.pair(), 20)
            error = None
        except (ProtocolError, asyncio.CancelledError) as e:
            error = e
        return c, user, error, gone


async def secret(c, allowed=True):
    peer = Peer(c)
    await peer.discover_services()
    await peer.discover_characteristics()
    x = peer.get_characteristics_by_uuid(UUID(SERVICE.replace("0001", "0004", 1)))[0]
    try:
        await x.write_value(b"hidden", with_response=True)
        value = await x.read_value()
    except att.ATT_Error as e:
        assert not allowed and e.error_code in (att.ATT_INSUFFICIENT_AUTHENTICATION_ERROR, att.ATT_INSUFFICIENT_ENCRYPTION_ERROR), e
        return peer
    assert allowed and value == b"hidden", value
    return peer


D = PairingDelegate


def method(chip_io, peer_io, expected, authenticated):
    async def case(w):
        chip, d = await w.chip(chip_io), await w.peer()
        c, user, error, _ = await w.pair(chip, d, peer_io)
        assert not error and user.did == expected, (error, user.did)
        e = await chip.event(PAIRED)
        assert (e[3], e[6]) == (0, authenticated), e
        await secret(c)
        await c.disconnect()
        await chip.event(DISCONNECTED)
        # Both start again; the keys are as in the flash
        keys = chip.keys()
        chip.stop()
        chip = await w.chip(chip_io, keys=keys)
        c = await d.connect(hci.Address(ADDRESS, hci.Address.PUBLIC_DEVICE_ADDRESS), timeout=5)
        await secret(c, False)
        await c.encrypt()
        e = await chip.event(ENCRYPTED)
        assert (e[3], e[6]) == (0, authenticated), e
        await secret(c)
        chip.stop()

    return case


async def wrong(w, chip_io, peer_io, code):
    chip, d = await w.chip(chip_io), await w.peer()
    for i in range(3):
        c, user, error, gone = await w.pair(chip, d, peer_io, wrong=True)
        assert error
        e = await chip.event(PAIRED)
        assert e[3] in code, e
        await asyncio.wait_for(gone.wait(), 2)
        await chip.event(DISCONNECTED)
    c, user, error, gone = await w.pair(chip, d, peer_io)
    assert error and user.did is None, "not refused"
    assert (await chip.event(PAIRED))[3] == 9
    await asyncio.wait_for(gone.wait(), 2)
    await chip.event(DISCONNECTED)
    chip.skipped = 61
    c, user, error, _ = await w.pair(chip, d, peer_io)
    assert not error and (await chip.event(PAIRED))[3] == 0
    await secret(c)
    chip.stop()


async def old_way(w):
    """LE legacy pairing is refused if a passkey is needed"""
    chip, d = await w.chip(DISPLAY), await w.peer()
    c, user, error, gone = await w.pair(chip, d, D.KEYBOARD_INPUT_ONLY, sc=False)
    assert error and (await chip.event(PAIRED))[3] == 3
    chip.stop()


async def no_display(w):
    """Just works is refused if a passkey is needed"""
    chip, d = await w.chip(DISPLAY), await w.peer()
    c, user, error, gone = await w.pair(chip, d, D.NO_OUTPUT_NO_INPUT)
    assert error and (await chip.event(PAIRED))[3]
    chip.stop()


async def chip_forgets(w):
    chip, d = await w.chip(DISPLAY), await w.peer()
    c, user, error, _ = await w.pair(chip, d, D.KEYBOARD_INPUT_ONLY)
    assert not error
    await chip.event(PAIRED)
    await c.disconnect()
    await chip.event(DISCONNECTED)
    chip.call("bt_forget_bonds")
    c = await d.connect(hci.Address(ADDRESS, hci.Address.PUBLIC_DEVICE_ADDRESS), timeout=5)
    try:
        await asyncio.wait_for(c.encrypt(), 5)
        assert False, "encrypted without the key"
    except hci.HCI_Error as e:
        assert e.error_code == hci.HCI_PIN_OR_KEY_MISSING_ERROR, e
    await c.disconnect()
    await chip.event(DISCONNECTED)
    c, user, error, _ = await w.pair(chip, d, D.KEYBOARD_INPUT_ONLY)
    assert not error and (await chip.event(PAIRED))[3] == 0
    await secret(c)
    chip.stop()


async def peer_forgets(w):
    chip = await w.chip(DISPLAY)
    for i in range(3):  # the key for this address is replaced
        d = await w.peer()
        c, user, error, _ = await w.pair(chip, d, D.KEYBOARD_INPUT_ONLY)
        assert not error and (await chip.event(PAIRED))[3] == 0
        await secret(c)
        await c.disconnect()
        await chip.event(DISCONNECTED)
        w.link.remove_controller(d.host.controller)
    chip.stop()


async def chip_asks(w):
    chip, d = await w.chip(YES_NO), await w.peer()
    user = User(D.DISPLAY_OUTPUT_AND_YES_NO_INPUT, chip)
    d.pairing_config_factory = lambda _: PairingConfig(sc=True, mitm=True, bonding=True, delegate=user)
    c = await d.connect(hci.Address(ADDRESS, hci.Address.PUBLIC_DEVICE_ADDRESS), timeout=5)
    c.on("security_request", lambda _: asyncio.create_task(c.pair()))
    e = await chip.event(CONNECTED)
    assert chip.call("bt_answer", e[1], PAIR, 0) == 0
    assert (await chip.event(PAIRED, 10))[3] == 0
    chip.stop()


async def gone_in_the_middle(w):
    """The other side goes while the passkey is shown; then it works"""
    chip, d = await w.chip(DISPLAY), await w.peer()
    user = User(D.KEYBOARD_INPUT_ONLY, chip)
    d.pairing_config_factory = lambda _: PairingConfig(sc=True, mitm=True, bonding=True, delegate=user)
    c = await d.connect(hci.Address(ADDRESS, hci.Address.PUBLIC_DEVICE_ADDRESS), timeout=5)
    await chip.event(CONNECTED)

    async def leave():
        user.did = "show"
        await chip.event(SHOW)
        await c.disconnect()
        await asyncio.Event().wait()

    user.get_number = leave
    pairing = asyncio.create_task(c.pair())
    await chip.event(DISCONNECTED)
    pairing.cancel()
    c, user, error, _ = await w.pair(chip, d, D.KEYBOARD_INPUT_ONLY)
    assert not error and (await chip.event(PAIRED))[3] == 0
    chip.stop()


async def data(w):
    chip, d = await w.chip(NOTHING), await w.peer()
    c = await d.connect(hci.Address(ADDRESS, hci.Address.PUBLIC_DEVICE_ADDRESS), timeout=5)
    peer = await secret(c, False)
    mtu = await peer.request_mtu(517)
    put, get = (peer.get_characteristics_by_uuid(UUID(SERVICE.replace("0001", x, 1)))[0] for x in ("0002", "0003"))
    got = asyncio.Queue()
    await get.subscribe(got.put_nowait)
    for n in (0, 1, 19, 100, 200):
        await put.write_value(bytes(range(n)), with_response=True)
        await asyncio.sleep(0.02)
        assert chip.message(chip.slots[0]) == bytes(range(n)), n
    for i in range(20):  # more than the queue has room for
        await asyncio.sleep(0.01)
        chip.send(chip.slots[1], b"value %d" % i)
    for i in range(20):
        assert await asyncio.wait_for(got.get(), 2) == b"value %d" % i
    assert await get.read_value() == b"value 19"
    await put.write_value(bytes(201), with_response=False)
    try:
        await put.write_value(bytes(201), with_response=True)
        assert False, "too long and taken"
    except att.ATT_Error as e:
        assert e.error_code == att.ATT_INVALID_ATTRIBUTE_LENGTH_ERROR
    try:
        for i in range(10):
            await put.write_value(bytes(200), with_response=True)
        assert False, "no end of room"
    except att.ATT_Error as e:
        assert i == 2 and e.error_code == att.ATT_INSUFFICIENT_RESOURCES_ERROR, (i, e)
    print("   MTU", mtu)
    chip.stop()


async def wrong_values(w):
    """From the Pico, which never sends them: they must not lead out of the memory for them"""
    chip = Chip(w.folder, w.link)
    setup = lambda name, io: struct.pack("<32sI6s3B3x", name, 0xFFFFFFFF, bytes(6), io, 0, 0)
    for name, io in ((32 * b"x", NOTHING), (30 * b"x", NOTHING), (b"x", KEYBOARD + 1)):
        assert chip.call("bt_begin", setup(name, io)) == -EINVAL, (name, io)
    chip.controller.link.remove_controller(chip.controller)
    chip, d = await w.chip(NOTHING), await w.peer()
    for service, uuid in ((17, 16), (255, 16), (16, 0), (2, 200)):
        assert chip.call("bt_gatt_add", struct.pack("<16s16s2B3H", b"s", b"u", service, uuid, READ, 20, 64)) == -EINVAL
    c = await d.connect(hci.Address(ADDRESS, hci.Address.PUBLIC_DEVICE_ADDRESS), timeout=5)
    peer = Peer(c)
    await peer.discover_services()
    await peer.discover_characteristics()
    get = peer.get_characteristics_by_uuid(UUID(SERVICE.replace("0001", "0003", 1)))[0]
    slot = chip.slots[1]
    control, status = chip.at["bt_control"] + 8 * slot + 4, chip.at["bt_status"] + 48 * slot
    for i, (says, there) in enumerate(((201, 208), (500, 504), (0xFFFFFFFF, 8), (100, 8), (4, 4))):
        count = chip.r32(control)
        for k, x in enumerate(struct.pack("<I", says)):
            chip.cpu.mem_write(chip.r32(status + 20) + (count + k) % chip.r32(status + 24), bytes([x]))
        chip.w32(control, count + there)
        await asyncio.sleep(0.05)
        assert chip.r32(status + 36) == i + 1 and chip.r32(status + 8) == count + there, (says, there)
        chip.send(slot, b"right %d" % i)
        await asyncio.sleep(0.05)
        assert await get.read_value() == b"right %d" % i
    chip.stop()


async def in_the_chip(w):
    """tests/wifi_bt/gatt_chip.c: characteristics that code in the chip answers for"""
    chip, d = await w.chip(NOTHING, program="bt_gatt_test"), await w.peer()
    value = lambda name: chip.r32(chip.at["test_" + name])
    chip.call("test_advertise", 30)
    found = asyncio.Queue()
    d.on("advertisement", found.put_nowait)
    await d.start_scanning(active=True)
    while (a := await asyncio.wait_for(found.get(), 5)).data.get(0xFF, raw=True) not in (b"one", b"two"):
        pass
    await d.stop_scanning()
    c = await d.connect(hci.Address(ADDRESS, hci.Address.PUBLIC_DEVICE_ADDRESS), timeout=5)
    peer = Peer(c)
    await peer.discover_services()
    await peer.discover_characteristics()
    slow, long, counter, fixed = (peer.get_characteristics_by_uuid(UUID.from_16_bits(0xA000 + i))[0] for i in range(4))
    for i, x in enumerate((slow, long, counter)):
        notes = [y for y in await peer.discover_descriptors(x) if y.type.to_bytes()[-4:] == bytes.fromhex("fef046dc")]
        assert len(notes) == 1 and await notes[0].read_value() == bytes([i, 0x12])
    assert await fixed.read_value() == b"fixed"

    async def answer(n, seconds=0.5):
        before = value("reads")
        while value("reads") == before:
            await asyncio.sleep(0.01)
        await asyncio.sleep(seconds)
        chip.call("test_answer", n)

    for n in (0, 5, 22, 23, 300, 512):  # the MTU is 23: read in parts, from one call
        before = value("reads")
        later = asyncio.create_task(answer(n))
        assert await slow.read_value() == bytes(i & 255 for i in range(n)), n
        await later
        assert value("reads") == before + 1, n
    later = asyncio.create_task(answer(40, 2.5))
    assert await slow.read_value() == bytes(range(40))
    await later
    later = asyncio.create_task(answer(-0x82))
    try:
        await slow.read_value()
        assert False, "no error"
    except att.ATT_Error as e:
        assert e.error_code == 0x82
    whole = bytes(i * 7 & 255 for i in range(512))
    for size in (512, 19):  # in parts of 18 bytes; the chip gets it once, with the last request
        before = value("writes")
        for i in range(0, size, 18):
            part = whole[i : i + 18][: size - i]
            r = await c.gatt_client.send_request(att.ATT_Prepare_Write_Request(
                attribute_handle=long.handle, value_offset=i, part_attribute_value=part))
            assert r.op_code == att.Opcode.ATT_PREPARE_WRITE_RESPONSE and r.part_attribute_value == part, r
        assert value("writes") == before
        r = await c.gatt_client.send_request(att.ATT_Execute_Write_Request(flags=1))
        assert r.op_code == att.Opcode.ATT_EXECUTE_WRITE_RESPONSE and value("writes") == before + 1, r
        assert value("written") == size and chip.cpu.mem_read(chip.at["test_value"], size) == whole[:size]
    await peer.request_mtu(517)
    await long.write_value(bytes(range(200)), with_response=True)
    assert value("written") == 200 and chip.cpu.mem_read(chip.at["test_value"], 200) == bytes(range(200))
    try:
        await long.write_value(b"\xff", with_response=True)
        assert False, "no error"
    except att.ATT_Error as e:
        assert e.error_code == 0x81
    assert chip.call("test_send", 0, 4) == -128 and not value("subscribed")
    got = asyncio.Queue()
    await counter.subscribe(got.put_nowait, prefer_notify=False)
    assert value("subscribed") == 2
    for i in range(5):
        assert chip.call("test_send", i, 4) == 0
        assert i or chip.call("test_send", 0, 4) == -11  # the one before is not confirmed
        assert await asyncio.wait_for(got.get(), 2) == struct.pack("<I", i)
        await asyncio.sleep(0.1)
        assert value("confirmed") == i + 1
    assert chip.call("test_send", 0, 0) == 0 and await asyncio.wait_for(got.get(), 2) == b""
    await asyncio.sleep(0.1)
    assert value("confirmed") == 6 and value("links") == 1
    chip.call("test_disconnect")
    await chip.event(DISCONNECTED)
    assert not value("subscribed") and value("links") == 101
    chip.stop()


CASES = {
    "compare": method(YES_NO, D.DISPLAY_OUTPUT_AND_YES_NO_INPUT, "compare", 1),
    "show": method(DISPLAY, D.KEYBOARD_INPUT_ONLY, "show", 1),
    "enter": method(KEYBOARD, D.DISPLAY_OUTPUT_ONLY, "enter", 1),
    "just works": method(NOTHING, D.NO_OUTPUT_NO_INPUT, None, 0),
    "wrong passkey": lambda w: wrong(w, DISPLAY, D.KEYBOARD_INPUT_ONLY, (4,)),
    "different numbers": lambda w: wrong(w, YES_NO, D.DISPLAY_OUTPUT_AND_YES_NO_INPUT, (4, 12)),
    "wrong passkey here": lambda w: wrong(w, KEYBOARD, D.DISPLAY_OUTPUT_ONLY, (4,)),
    "old way": old_way,
    "no display": no_display,
    "chip forgets": chip_forgets,
    "peer forgets": peer_forgets,
    "chip asks": chip_asks,
    "gone in the middle": gone_in_the_middle,
    "data": data,
    "wrong values": wrong_values,
    "in the chip": in_the_chip,
}


async def main():
    failed = 0
    for name in sys.argv[2:] or CASES:
        try:
            await asyncio.wait_for(CASES[name](World(sys.argv[1])), 90)
            print("ok:", name, flush=True)
        except Exception as e:  # also those of Bumble
            failed += 1
            print("FAILED:", name, type(e).__name__, e, flush=True)
            if os.environ.get("TRACE"):
                traceback.print_exc()
    os._exit(failed > 0)  # tasks of Bumble are still there


if __name__ == "__main__":
    asyncio.run(main())
