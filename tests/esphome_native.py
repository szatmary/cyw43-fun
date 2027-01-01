"""Tests the ESPHome native API of modules/net/esphome on this PC, without a board: python tests/esphome_native.py.

Needs a C compiler with AddressSanitizer. Most tests need aioesphomeapi, the client that Home Assistant uses; without
it they are skipped."""

import asyncio
import base64
import os
from pathlib import Path
import queue
import random
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest

try:
    import aioesphomeapi as api
except ImportError:
    api = None

ROOT = Path(__file__).resolve().parents[1]
KEY = base64.b64encode(bytes(range(32))).decode()
DOOR, TEMPERATURE, PUMP, LAMP, RESTART, TARGET, STATE, PLAIN, DIM = range(9)
ON, VALUE, COLOR, TRANSITION, PRESSED = 1, 2, 4, 8, 16
CLIENTS = 3


def setUpModule():
    global folder, program
    folder = tempfile.TemporaryDirectory()
    program = Path(folder.name) / "esphome_native"
    engine, crypto = ROOT / "modules/net/esphome", ROOT / "modules/net/crypto"
    sources = [p for p in engine.glob("*.c") if p.name not in ("esphome.c", "esphome_args.c")]  # for the Pico
    cc = ["cc", "-std=gnu11", "-g", "-O1", "-Wall", "-Wextra", "-Werror", "-Wno-missing-field-initializers", "-fsanitize=address,undefined",
          "-fno-sanitize-recover=all", f"-I{engine}", f"-I{crypto}"]
    subprocess.run([*cc, ROOT / "tests/esphome/main.c", ROOT / "tests/sha256_blocks.c", crypto / "sha256.c",
                    crypto / "crypto_slices.c", crypto / "monocypher-ed25519.c", *sources, "-o", program], check=True)
    subprocess.run([*cc, f"-I{ROOT / 'modules/net'}", ROOT / "tests/esphome/args.c", engine / "esphome_args.c",
                    "-o", program.with_name("args")], check=True)


def tearDownModule():
    folder.cleanup()


class Device:
    def __init__(self, encrypted=True, small=False):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.p = subprocess.Popen([program, str(self.port), str(int(encrypted)), str(int(small))], text=True,
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.lines = queue.Queue()
        self.reader = threading.Thread(target=self.read)
        self.reader.start()
        assert self.line() == "ready"

    def read(self):
        for l in self.p.stdout:
            self.lines.put(l.strip())

    def line(self, seconds=5):
        return self.lines.get(timeout=seconds)

    def find(self, word):
        """The next line that starts so, without this word"""
        while (l := self.line().split())[0] != word:
            pass
        return l[1:]

    def command(self):
        entity, has, on, *values, ms = self.find("command")
        return int(entity), int(has), int(on), *map(float, values), int(ms)

    def say(self, text):
        self.p.stdin.write(text + "\n")
        self.p.stdin.flush()

    def end(self):
        self.p.stdin.close()
        error = self.p.stderr.read()
        code = self.p.wait()
        self.reader.join()
        self.p.stdout.close()
        self.p.stderr.close()
        assert not code, error


@unittest.skipUnless(api, "needs aioesphomeapi")
class Client(unittest.IsolatedAsyncioTestCase):
    key = KEY
    small = False

    async def asyncSetUp(self):
        self.d = Device(self.key is not None, self.small)
        self.clients = []

    async def asyncTearDown(self):
        for c in self.clients:
            await c.disconnect(force=True)
        self.d.end()

    async def client(self, key=0, on_stop=None):
        c = api.APIClient("127.0.0.1", self.d.port, None, client_info="test", noise_psk=self.key if key == 0 else key)
        self.clients.append(c)
        await asyncio.wait_for(c.connect(on_stop=on_stop, login=True), 10)
        return c

    async def states(self, c):
        """Subscribes. Gives a function that waits until an entity has a state that fits"""
        got, event = {}, asyncio.Event()

        def on_state(s):
            got[type(s).__name__, s.key] = s
            event.set()
        c.subscribe_states(on_state)
        entities, _ = await c.list_entities_services()
        self.entities = entities

        async def wait(entity, fits=lambda s: True):
            e = entities[entity]
            name = type(e).__name__.replace("Info", "State")
            async with asyncio.timeout(5):
                while (name, e.key) not in got or not fits(got[name, e.key]):
                    event.clear()
                    await event.wait()
            return got[name, e.key]
        return wait

    async def test_info(self):
        c = await self.client()
        i = await c.device_info()
        self.assertEqual((i.name, i.friendly_name, i.mac_address), ("cyw-test", "Test of cyw43-fun", "28:CD:C1:00:AB:CD"))
        self.assertEqual((i.project_name, i.project_version, i.model), ("cyw43-fun.PC", "1.2", "PC"))
        self.assertEqual((i.esphome_version, i.manufacturer), ("cyw43-fun", "cyw43-fun"))
        self.assertEqual(i.api_encryption_supported, self.key is not None)
        self.assertEqual(i.bluetooth_proxy_feature_flags, 0)

    async def test_entities(self):
        c = await self.client()
        e, services = await c.list_entities_services()
        self.assertEqual([type(x).__name__ for x in e], [
            "BinarySensorInfo", "SensorInfo", "SwitchInfo", "LightInfo", "ButtonInfo", "NumberInfo", "TextSensorInfo",
            "LightInfo", "LightInfo"])
        self.assertEqual(services, [])
        self.assertEqual(len({x.key for x in e}), 9)
        self.assertEqual([x.object_id for x in e], ["door", "temperature", "pump", "lamp__", "restart", "target", "state",
                                                    "plain", "dim"])
        from aioesphomeapi.object_id import compute_object_id
        self.assertEqual([compute_object_id(x.name) for x in e], [x.object_id for x in e])
        self.assertEqual(e[DOOR].device_class, "door")
        t = e[TEMPERATURE]
        self.assertEqual((t.name, t.unit_of_measurement, t.device_class, t.accuracy_decimals, t.state_class),
                         ("Temperature", "\u00b0C", "temperature", 1, api.SensorStateClass.MEASUREMENT))
        self.assertEqual(e[PUMP].icon, "mdi:pump")
        n = e[TARGET]
        self.assertEqual((n.min_value, n.max_value, n.step, n.unit_of_measurement), (-10, 50, 0.5, "\u00b0C"))
        self.assertEqual(e[RESTART].device_class, "restart")
        self.assertEqual(e[STATE].entity_category, api.EntityCategory.DIAGNOSTIC)
        self.assertEqual([e[i].supported_color_modes for i in (LAMP, PLAIN, DIM)], [[35], [1], [3]])

    async def test_states(self):
        d, c = self.d, await self.client()
        d.say("state 1 0 21.5 0 0 0")
        wait = await self.states(c)
        self.assertTrue((await wait(DOOR)).missing_state)
        self.assertTrue((await wait(STATE)).missing_state)
        self.assertEqual((await wait(TEMPERATURE)).state, 21.5)
        d.say("state 0 1 0 0 0 0")
        self.assertTrue((await wait(DOOR, lambda s: not s.missing_state)).state)
        d.say("state 0 0 0 0 0 0")
        await wait(DOOR, lambda s: not s.state and not s.missing_state)
        d.say("state 2 1 0 0 0 0")
        await wait(PUMP, lambda s: s.state)
        d.say("state 5 0 -3.5 0 0 0")
        await wait(TARGET, lambda s: s.state == -3.5)
        d.say("text 6 running \u00e4")
        await wait(STATE, lambda s: s.state == "running \u00e4")
        d.say("text 6 " + "x" * 127)
        await wait(STATE, lambda s: s.state == "x" * 127)
        d.say("state 3 1 0.5 1 0.25 0")
        s = await wait(LAMP, lambda s: s.state)
        self.assertEqual((s.brightness, s.color_brightness, s.red, s.green, s.blue, s.color_mode), (0.5, 1, 1, 0.25, 0, 35))
        d.say("state 7 1 0 0 0 0")
        self.assertEqual((await wait(PLAIN, lambda s: s.state)).color_mode, 1)
        for bad in ("text 6 " + "x" * 128, "text 1 warm", "state 4 1 0 0 0 0", "state 99 1 0 0 0 0"):
            d.say(bad)
            await asyncio.to_thread(d.find, "refused")

    async def command(self, c):
        await asyncio.sleep(0)
        return await asyncio.to_thread(self.d.command)

    async def test_commands(self):
        c = await self.client()
        await self.states(c)
        k = [e.key for e in self.entities]
        c.switch_command(k[PUMP], True)
        self.assertEqual((await self.command(c))[:3], (PUMP, ON, 1))
        c.switch_command(k[PUMP], False)
        self.assertEqual((await self.command(c))[:3], (PUMP, ON, 0))
        c.button_command(k[RESTART])
        self.assertEqual((await self.command(c))[:2], (RESTART, PRESSED))
        for v in (-10, 50, 0, 20.5):
            c.number_command(k[TARGET], v)
            self.assertEqual((await self.command(c))[:4], (TARGET, VALUE, 0, v))
        for v in (-10.5, 50.5, float("nan"), float("inf"), -float("inf")):
            c.number_command(k[TARGET], v)
        c.light_command(k[LAMP], state=True, brightness=0.5, color_mode=35, rgb=(1, 0.5, 0), color_brightness=0.25,
                        transition_length=1.5)
        self.assertEqual(await self.command(c), (LAMP, ON | VALUE | COLOR | TRANSITION, 1, 0.5, 1, 0.5, 0, 0.25, 1500))
        c.light_command(k[LAMP], state=False)
        self.assertEqual((await self.command(c))[:3], (LAMP, ON, 0))
        c.light_command(k[LAMP], rgb=(0, 0, 1))
        self.assertEqual(await self.command(c), (LAMP, COLOR, 0, 0, 0, 0, 1, 1, 0))
        c.light_command(k[LAMP], brightness=1.5)
        c.light_command(k[LAMP], rgb=(0, -1, 0))
        c.light_command(k[PLAIN], state=True, brightness=1, rgb=(1, 1, 1))  # it can do less
        self.assertEqual((await self.command(c))[:3], (PLAIN, ON, 1))
        c.switch_command(k[LAMP], True)  # the key of something else
        c.switch_command(12345, True)
        c.switch_command(k[PUMP], True)
        self.assertEqual((await self.command(c))[:3], (PUMP, ON, 1))

    async def test_slow_pico(self):  # commands wait, none gets lost
        c = await self.client()
        await self.states(c)
        self.d.say("hold 1")
        for i in range(61):
            c.number_command(self.entities[TARGET].key, i - 10)
        await asyncio.sleep(0.3)
        self.d.say("hold 0")
        for i in range(61):
            self.assertEqual((await self.command(c))[3], i - 10)

    async def test_time_and_log(self):
        c = await self.client()
        lines = asyncio.Queue()
        c.subscribe_logs(lambda m: lines.put_nowait((m.level, m.message)), log_level=api.LogLevel.LOG_LEVEL_INFO)
        await self.states(c)
        seconds, = await asyncio.to_thread(self.d.find, "time")
        self.assertLess(abs(int(seconds) - time.time()), 3)
        await c.device_info()
        self.d.say("log 5 too much")
        self.d.say("log 3 hello")
        self.assertEqual(await asyncio.wait_for(lines.get(), 5), (3, b"hello"))

    async def test_several_clients(self):
        cs = [await self.client() for _ in range(CLIENTS)]
        waits = [await self.states(c) for c in cs]
        for i in range(50):
            self.d.say(f"state 1 0 {i} 0 0 0")
        for w in waits:
            await w(TEMPERATURE, lambda s: s.state == 49)
        with self.assertRaises(api.APIConnectionError):
            await self.client()
        await cs[0].disconnect()
        await asyncio.sleep(0.1)
        await (await self.client()).device_info()
        self.d.say("state 1 0 77 0 0 0")
        await waits[2](TEMPERATURE, lambda s: s.state == 77)

    async def test_lost_connection(self):
        for i in range(10):
            c = await self.client()
            await self.states(c)
            sock = c._get_connection()._socket
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))  # a reset
            sock.shutdown(socket.SHUT_RDWR) if i % 2 else c._get_connection().force_disconnect()
            await asyncio.sleep(0.05)
        await (await self.client()).device_info()

    async def test_goodbye(self):
        stopped = asyncio.get_running_loop().create_future()

        async def on_stop(expected):
            stopped.set_result(expected)
        await self.client(on_stop=on_stop)
        self.d.say("bye")
        self.assertTrue(await asyncio.wait_for(stopped, 5))

    async def test_wrong_key(self):
        if self.key is None:
            with self.assertRaises(api.APIConnectionError) as e:
                await self.client(key=KEY)
            self.assertIn("plaintext", str(e.exception))
            return
        for _ in range(5):
            with self.assertRaises(api.InvalidEncryptionKeyAPIError) as e:
                await self.client(key=base64.b64encode(bytes(32)).decode())
            self.assertEqual(e.exception.received_name, "cyw-test")
            self.assertEqual(e.exception.received_mac, "28cdc100abcd")
        with self.assertRaises(api.RequiresEncryptionAPIError):
            await self.client(key=None)
        await (await self.client()).device_info()


class Plain(Client):
    key = None


class Small(Client):  # each byte in a packet of its own
    small = True


def number(n):
    out = b""
    while n > 127:
        out += bytes([n & 127 | 128])
        n >>= 7
    return out + bytes([n])


def message(type, body=b""):
    return b"\0" + number(len(body)) + number(type) + body


class Arguments(unittest.TestCase):
    def test_arguments(self):
        subprocess.run([program.with_name("args")], check=True, stdout=subprocess.DEVNULL)


class Raw(unittest.TestCase):
    def connect(self, d):
        return socket.create_connection(("127.0.0.1", d.port), timeout=5)

    def hello(self, d):
        s = self.connect(d)
        s.sendall(message(1))
        self.assertEqual(s.recv(3)[2:], b"\2")
        return s

    def alive(self, d):
        for _ in range(100):
            try:
                with self.connect(d) as s:
                    s.sendall(message(7))
                    if s.recv(100) == message(8):
                        return
            except ConnectionError:
                pass
            time.sleep(0.05)
        self.fail("no answer")

    def test_order(self):
        d = Device(False)
        with self.connect(d) as s:
            s.sendall(message(9))  # no hello before
            self.assertEqual(self.rest(s), b"")
        with self.hello(d) as s:
            s.sendall(message(5))
            self.assertTrue(self.rest(s).endswith(message(6)))
        d.end()

    def rest(self, s):
        out = b""
        try:
            while b := s.recv(1000):
                out += b
        except ConnectionResetError:
            pass
        return out

    def test_silence(self):
        d = Device(False)
        with self.connect(d) as s:  # no hello
            time.sleep(0.1)
            d.say("later 19")
            s.settimeout(0.3)
            self.assertRaises(TimeoutError, s.recv, 1)
            d.say("later 2")
            self.assertEqual(self.rest(s), b"")
        with self.hello(d) as s:
            s.settimeout(0.3)
            self.assertRaises(TimeoutError, self.rest, s)
            d.say("later 61")
            self.assertEqual(s.recv(100), message(7))
            s.sendall(message(8))
            time.sleep(0.1)
            d.say("later 61")
            self.assertEqual(s.recv(100), message(7))
            d.say("later 90")
            self.assertEqual(self.rest(s), b"")
        d.end()

    def test_malformed(self):
        d = Device(False)
        for bad in (b"\2", b"\0" + b"\xff" * 30, b"\0" + number(20000) + b"\1", b"\1\0\0", b"\0\xff\xff\xff\xff\x0f\1"):
            with self.connect(d) as s:
                s.sendall(bad)
                self.rest(s)
        self.alive(d)
        d.end()
        d = Device(True)
        for bad in (b"\1\xff\xff", b"\1\0\1x", b"\1\0\0\1\0\0", b"\1\0\0\1\0\x31\0" + bytes(48), b"\1\0\0\1\0\x31\1" + bytes(48)):
            with self.connect(d) as s:
                s.sendall(bad)
                self.rest(s)
        d.end()

    def test_random(self):
        seed = int(os.environ.get("ESPHOME_SEED", random.randrange(10**7)))
        print(f"ESPHOME_SEED={seed}")
        r = random.Random(seed)
        for encrypted in (False, True):
            d = Device(encrypted)
            d.say("hold 0")
            fields = [number(f << 3 | t) for f in range(1, 30) for t in (0, 2, 5, 1, 3)]
            for _ in range(300):
                with self.connect(d) as s:
                    data = b"\1\0\0" if encrypted else message(1)
                    for _ in range(r.randrange(8)):
                        body = b"".join(r.choice(fields) + r.randbytes(r.choice((0, 1, 4, 8))) for _ in range(r.randrange(9)))
                        kind = r.random()
                        if kind < 0.1:
                            data += r.randbytes(r.randrange(200))
                        elif encrypted:
                            data += b"\1" + struct.pack(">H", len(body)) + body
                        else:
                            data += message(r.choice((1, 3, 5, 7, 9, 11, 20, 28, 32, 33, 37, 51, 62, r.randrange(70000))), body)
                    try:
                        s.sendall(data[:r.randrange(len(data) + 1)] if r.random() < 0.3 else data)
                        if r.random() < 0.3:
                            s.settimeout(0.005)
                            s.recv(5000)
                    except (ConnectionError, TimeoutError):
                        pass
            if not encrypted:
                self.alive(d)
            d.end()


if __name__ == "__main__":
    unittest.main()
