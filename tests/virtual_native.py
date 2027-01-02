"""The access point and the network for virtual boards (tests/virtual) on this PC:  python tests/virtual_native.py [-v] [name ...]
The station is firmware/wifi and firmware/ip compiled for the PC, see virtual/station.py. Needs PICO_SDK_PATH and the package
cryptography."""
import asyncio, contextlib, ctypes, errno, os, pathlib, random, shutil, socket, struct, sys, tempfile, time, unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "virtual"))
import network, station
from access_point import AccessPoint, network_key
from air import NAME, PASSWORD, World
from network import PC
from cipher import HIDDEN
from radio import Trouble
import radio

DATA = random.Random(1).randbytes(300000)
verbose = "-v" in sys.argv


def log(text):
    if verbose:
        print("   ", text, flush=True)


@contextlib.asynccontextmanager
async def world(stations=1, password=PASSWORD, seed=1, wait=True, trouble={}, finished=None, **options):
    with tempfile.TemporaryDirectory(prefix="air") as folder:
        loop = asyncio.get_running_loop()
        t = Trouble(seed=seed)
        for name, value in trouble.items():
            t.set(name, value)
        w = World(loop, folder, t, log, **options)
        await w.start(shutil.copy(gateway, folder))
        w.stations = [station.Station(loop, folder, library, i, NAME.encode(), password.encode(),
                                      "security" not in options if finished is None else finished) for i in range(stations)]
        os.environ["CYW_AIR"] = folder
        try:
            if wait:  # also for the access point: it has the keys a moment after the station, with message 4
                for s in w.stations:
                    await s.until(lambda: s.up and any(x.up and x.address == s.address for x in w.point.stations.values()), 20)
            yield w
        finally:
            for s in w.stations:
                s.close()
            w.close()
            log(dict(w.air.count | w.point.count | w.network.count))


def setUpModule():
    global library, gateway, temporary
    temporary = tempfile.TemporaryDirectory()
    library, gateway = station.build(temporary.name), network.build(temporary.name)


def tearDownModule():
    temporary.cleanup()


def in_thread(f, *a):
    return asyncio.get_running_loop().run_in_executor(None, f, *a)


def read_all(s):
    data = bytearray()
    while part := s.recv(65536):
        data += part
    return bytes(data)


class Tests(unittest.IsolatedAsyncioTestCase):
    async def exchange(t, w, s, size=len(DATA), limit_s=60):
        """A connection from the station to a server of the PC, data both ways at once, and the end of it"""
        def serve():
            c, _ = server.accept()
            with c:
                c.settimeout(limit_s)
                c.sendall(DATA[:size][::-1])
                c.shutdown(socket.SHUT_WR)
                return read_all(c)
        with socket.create_server(("127.0.0.1", 0)) as server:
            server.settimeout(limit_s)
            theirs = in_thread(serve)
            w.from_port = getattr(w, "from_port", 50000) + 1
            i = await s.connect(PC, server.getsockname()[1], w.from_port)
            t.assertEqual(s.ip_stack.condition(i), station.CONNECTED)
            sends = asyncio.create_task(s.send(i, DATA[:size]))
            got = await s.receive_all(i, size, limit_s)
            await sends
            s.ip_stack.end(i)
            t.assertTrue(got == DATA[:size][::-1], "%d of %d bytes" % (len(got), size))
            t.assertTrue(await theirs == DATA[:size])
            s.ip_stack.close(i)


class Joining(Tests):
    async def test_join_and_data(t):
        for mixed in False, True:
            async with world(mixed=mixed) as w:
                s, = w.stations
                t.assertIsNotNone(await w.network.ping(s.ip))
                began = time.monotonic()
                await t.exchange(w, s)
                log("300 KB each way in %.2f s" % (time.monotonic() - began))
                t.assertEqual(w.point.count["wrong"], 0)

    async def test_wrong_password(t):
        async with world(password="not this one", wait=False) as w:
            await asyncio.sleep(6)
            t.assertFalse(w.stations[0].up)
            t.assertGreater(w.point.count["wrong"], 0)

    async def test_frames_to_everybody(t):
        """A broadcast that is asked for, with both ciphers, and a new group key every time"""
        for mixed in False, True:
            async with world(mixed=mixed) as w:
                s, = w.stations
                for _ in range(5):
                    w.network.macs.clear()  # so it has to ask everybody for the address
                    t.assertIsNotNone(await w.network.ping(s.ip))
                    w.point.change_group_key()
                    await s.until(lambda: not w.point.old_group)
                t.assertEqual(w.point.count["group keys"], 5)

    async def test_new_keys_during_data(t):
        async with world(mixed=True) as w:
            s, = w.stations
            work = asyncio.create_task(t.exchange(w, s))
            while not work.done():
                w.point.new_pair_keys()
                await s.until(lambda: not any(x.waits for x in w.point.stations.values()))
                w.point.change_group_key()
                await s.until(lambda: not w.point.old_group)
                await asyncio.sleep(0.05)
            await work
            log("%d pair keys" % w.point.count["pair keys"])
            t.assertGreater(w.point.count["pair keys"], 2)
            t.assertEqual(s.joins, 1)

    async def test_goes_and_comes_back(t):
        """The station joins the same access point once more, and its network was never lost"""
        async with world() as w:
            s, = w.stations
            w.point.switch_off()
            await asyncio.sleep(1)
            w.point.switch_on()
            await s.until(lambda: s.joins == 2, 20)
            await t.exchange(w, s, 20000)
            w.point.throw_out(w.point.stations[s.address], 2)
            await s.until(lambda: s.joins == 3, 20)
            await t.exchange(w, s, 20000)
            t.assertEqual(s.links, 1)

    async def test_keeps_packets_for_a_sleeping_station(t):
        """Until a frame of it says that it is awake"""
        async with world() as w:
            s, = w.stations
            x, = w.point.stations.values()
            await w.network.ping(s.ip)  # else it is asked for its address, and its answer shows that it is awake
            w.point.sleeps(x, True)
            t.assertIsNone(await w.network.ping(s.ip, 56, 0.5))
            t.assertEqual(w.point.waiting(), bytes([5, 4, 0, 1, 0, 1 << x.id]))
            await t.exchange(w, s, 20000)
            t.assertFalse(x.kept or x.asleep)

    async def test_several(t):
        async with world(stations=3) as w:
            await asyncio.gather(*(t.exchange(w, s) for s in w.stations))


class Wpa3(Tests):
    async def joined(t, w, s, joins):
        await s.until(lambda: s.joins == joins and s.up and any(x.up for x in w.point.stations.values()), 20)
        t.assertIsNotNone(await w.network.ping(s.ip))

    async def test_joins(t):
        """Both ways from the password to a point, alone and next to WPA2, with a token and without"""
        for options in (dict(security="wpa3"), dict(security="both"), dict(security="wpa3", by_hash=False),
                        dict(security="both", by_hash=False, mixed=False), dict(security="wpa3", wants_token=True), dict(security="wpa3", as_vendor=True),
                        dict(security="wpa3", by_hash=False, wants_token=True)):
            with t.subTest(**options):
                async with world(**options) as w:
                    s, = w.stations
                    t.assertIsNotNone(await w.network.ping(s.ip))
                    await t.exchange(w, s, 50000)
                    t.assertTrue(all(x.wpa3 for x in w.point.stations.values()))
                    count = w.point.count
                    t.assertEqual(count["commits by hash"] > 0, options.get("by_hash", True))
                    t.assertEqual(count["commits by hunting"] > 0, not options.get("by_hash", True))
                    t.assertEqual(count["tokens"], options.get("wants_token", False))
                    t.assertEqual(count["wrong"] + count["not protected"], 0)

    async def test_wpa2_with_the_password(t):
        async with world(finished=False) as w:
            t.assertIsNotNone(await w.network.ping(w.stations[0].ip))

    async def test_wrong_password_wpa3(t):
        for by_hash in True, False:
            async with world(password="not this one", wait=False, security="wpa3", by_hash=by_hash) as w:
                await asyncio.sleep(6)
                t.assertFalse(w.stations[0].up)
                t.assertGreater(w.point.count["wrong passwords"], 0)
                t.assertEqual(w.point.count["pair keys"], 0)

    async def test_new_keys(t):
        """For data and for protected frames to everybody, which the access point uses for a real goodbye at the end"""
        for as_vendor in False, True:
            with t.subTest(as_vendor=as_vendor):
                async with world(security="wpa3", as_vendor=as_vendor) as w:
                    s, = w.stations
                    for _ in range(4):
                        w.point.change_group_key()
                        await s.until(lambda: not w.point.old_group)
                        had = w.point.count["pair keys"]
                        w.point.new_pair_keys()
                        await s.until(lambda: w.point.count["pair keys"] == had + 1)
                        w.network.macs.clear()
                        t.assertIsNotNone(await w.network.ping(s.ip))
                    t.assertEqual((s.joins, w.point.count["wrong"]), (1, 0))
                    w.point.manage_all(0xc0, b"\2\0")
                    # At the same one again. This one here has not forgotten us: as the vendor's it answers without SAE then, and we search
                    await s.until(lambda: s.joins == 2 or not s.up, 6)

    async def test_kept_key(t):
        """The next join with the same access point needs no SAE. An access point that has started again knows nothing of it, so that is
        the only time with a new SAE. And none of it is left after the board has left"""
        async with world(security="wpa3") as w:
            s, count = w.stations[0], w.point.count
            for n in range(1, 4):
                w.point.manage_all(0xc0, b"\2\0")
                await t.joined(w, s, n + 1)
                t.assertEqual((count["commits by hash"], count["kept keys"], count["forgotten keys"]), (1, n, 0))
            t.assertIsNotNone(await w.network.ping(s.ip))
            w.point.switch_off()
            w.point.switch_on()
            await t.joined(w, s, 5)
            t.assertEqual((count["commits by hash"], count["kept keys"], count["forgotten keys"]), (2, 3, 1))
            s.start_again(NAME.encode(), PASSWORD.encode())
            await t.joined(w, s, 6)
            t.assertEqual((count["commits by hash"], count["kept keys"]), (3, 3))
            t.assertEqual(count["wrong"], 0)

    async def test_forged_goodbye(t):
        """Without protection: it asks the access point and stays. To everybody with a wrong proof, or an old one: nothing happens"""
        async with world(security="wpa3") as w:
            s, = w.stations
            for n in range(3):
                w.point.forge_goodbye()
                await s.until(lambda: w.point.count["queries of stations"] == n + 1, 1)
                await asyncio.sleep(0.05)
            w.point.manage_all(0xc0, b"\2\0", key=bytes(16))
            w.point.manage_all(0xd0, b"\x05\0")
            w.point.manage_all(0xc0, b"\2\0", number=1)
            w.air.send_all(w.point, w.point.head(0xc0, b"\xff" * 6) + b"\2\0")
            await asyncio.sleep(1.5)
            t.assertEqual((s.up, s.joins, w.point.count["queries of stations"]), (True, 1, 3))
            t.assertEqual(w.point.count["wrong"], 0)
            kept = []
            send_all = w.air.send_all
            w.air.send_all = lambda point, frame, dbm=None: (frame[0] == 0xd0 and kept.append(frame), send_all(point, frame, dbm))
            w.point.manage_all(0xd0, b"\x05\0")
            await asyncio.sleep(0.1)
            send_all(w.point, b"\xc0" + kept[0][1:])  # another kind of frame with the proof of that one
            await asyncio.sleep(0.2)
            t.assertTrue(s.up)

    async def test_real_goodbye(t):
        async with world(security="wpa3") as w:
            s, = w.stations
            w.point.throw_out(next(iter(w.point.stations.values())), 5)
            await t.joined(w, s, 2)
            s.start_again(NAME.encode(), PASSWORD.encode())  # leaves, with protection too
            await t.joined(w, s, 3)
            t.assertEqual(w.point.count["not protected"] + w.point.count["queries"], 0)

    async def test_access_point_starts_again(t):
        """Then it has no keys, and says so without protection"""
        async with world(security="wpa3") as w:
            s, = w.stations
            w.point.switch_off()
            w.point.switch_on()
            await t.joined(w, s, 2)

    async def test_forged_beacon(t):
        """Of an access point that seems to have just started"""
        async with world(security="wpa3") as w:
            s, = w.stations
            clock, w.point.clock = w.point.clock, lambda: 1
            w.air.send_all(w.point, w.point.head(0x80, b"\xff" * 6) + w.point.about() + w.point.more())
            w.point.clock = clock
            await s.until(lambda: w.point.count["queries of stations"] == 1, 1)
            await asyncio.sleep(1.5)
            t.assertEqual((s.up, s.joins), (True, 1))

    async def test_as_vendor(t):
        """In its mixed mode it does not believe our encrypted goodbye. Then it says nothing useful until one without encryption comes"""
        async with world(security="both", as_vendor=True) as w:
            s, = w.stations
            take = w.point.take

            def goodbye(f):
                if f[0] != 0xa0:
                    take(f)
                elif not f[1] & HIDDEN and f[10:16] in w.point.stations:
                    w.point.forget(w.point.stations[f[10:16]])
            w.point.take = goodbye
            s.start_again(NAME.encode(), PASSWORD.encode())
            await t.joined(w, s, 2)

    async def test_station_starts_again(t):
        """Without a goodbye: the access point asks it whether it is still there, and lets it in when nobody answers"""
        async with world(security="wpa3") as w:
            s, = w.stations
            w.trouble.set("lost_from", 100)
            s.start_again(NAME.encode(), PASSWORD.encode())
            await asyncio.sleep(0.05)
            w.trouble.set("lost_from", 0)
            await t.joined(w, s, 2)
            t.assertEqual((w.point.count["queries"], w.point.count["queries answered"]), (1, 0))

    async def test_somebody_joins_with_our_address(t):
        """Who has no password but our address, or asks to join without SAE, does not throw us out: we still have our keys"""
        async with world(security="wpa3") as w:
            s, = w.stations
            s.message(radio.FRAME, b"\0\0\0\0" + w.point.address + s.address + w.point.address + b"\0\0" + b"\x11\4\x0a\0", 1)
            await s.until(lambda: w.point.count["queries answered"] == 1, 1)
            await asyncio.sleep(0.6)
            t.assertIsNotNone(await w.network.ping(s.ip))
            t.assertEqual(s.joins, 1)

    async def test_our_commit_comes_back(t):
        """Somebody sends it back to us before the access point answers, and a second time a commit that is on no curve"""
        async with world(security="wpa3", wait=False) as w:
            s, = w.stations
            meet, sent = w.point.meet, []

            def with_mirror(sender, step, status, data):
                if step == 1 and not sent:
                    w.point.manage(0xb0, sender, struct.pack("<HHH", 3, 1, status) + data)
                sent.append(step)
                meet(sender, step, status, data)
            w.point.meet = with_mirror
            await t.joined(w, s, 1)
            t.assertEqual(w.point.count["wrong passwords"], 0)

    async def test_frames_of_the_join_get_lost(t):
        for seed in range(3):
            async with world(security="both", seed=seed, trouble=dict(lost_to=30, lost_from=30, unheard_to=20, late_ms=300)) as w:
                w.trouble.set("lost_to", 0), w.trouble.set("lost_from", 0)  # a broadcast is sent only once
                t.assertIsNotNone(await w.network.ping(w.stations[0].ip))

    async def test_no_step_down(t):
        """A network that we know with WPA3 is not joined with WPA2 any more. With the finished key it is, as the user wants that"""
        def another(security):
            w.point.switch_off()
            return AccessPoint(w.loop, w.air, random.Random(2), NAME.encode(), PASSWORD.encode(), w.network.receive, log, security=security)
        async with world(security="both") as w:
            s, = w.stations
            t.assertTrue(all(x.wpa3 for x in w.point.stations.values()))
            old, w.point = w.point, another("wpa2")
            w.points.append(w.point)
            w.point.switch_on()
            await s.until(lambda: not s.up, 15)
            await asyncio.sleep(6)
            t.assertFalse(s.up)
            s.start_again(NAME.encode(), PASSWORD.encode())
            await asyncio.sleep(6)
            t.assertEqual((s.up, w.point.stations), (False, {}))
            t.assertTrue(ctypes.c_bool.in_dll(s.c, "join_unfit"))
            s.start_again(NAME.encode(), network_key(NAME.encode(), PASSWORD.encode()).hex().encode())
            await t.joined(w, s, 2)

    async def test_finished_key(t):
        """It is for WPA2 only"""
        async with world(security="both", finished=True) as w:
            t.assertFalse(any(x.wpa3 for x in w.point.stations.values()))
        async with world(security="wpa3", finished=True, wait=False) as w:
            await asyncio.sleep(5)
            t.assertEqual(w.point.stations, {})

    async def test_wpa3_before_a_stronger_wpa2(t):
        async with world(security="wpa3", dbm=-70, wait=False) as w:
            other = AccessPoint(w.loop, w.air, random.Random(2), NAME.encode(), PASSWORD.encode(), w.network.receive, log, channel=3,
                                address=bytes.fromhex("021a11000009"), dbm=-30)
            other.switch_on()
            await t.joined(w, w.stations[0], 1)
            t.assertEqual(other.stations, {})
            other.switch_off()


class Faults(Tests):
    """That firmware/wifi had"""

    def lose_message_4(t, w):
        take, lost = w.point.keys_message, []

        def lose_one(s, message):
            if s.waits == "4" and not lost:
                lost.append(message)
            else:
                take(s, message)
        w.point.keys_message = lose_one

    async def test_message_4_lost(t):
        """The access point did not get the last message about keys, and repeats message 3, not encrypted as the first time: it has no
        keys yet"""
        async with world(wait=False) as w:
            t.lose_message_4(w)
            await w.stations[0].until(lambda: w.point.count["pair keys"], 20)
            t.assertEqual(w.stations[0].joins, 1)
            await t.exchange(w, w.stations[0], 20000)

    async def test_new_start_before_a_beacon(t):
        """The access point starts again before the station, just joined, has heard a beacon: it has only that of its search"""
        async with world(wait=False) as w:
            s, = w.stations
            authenticate = w.point.authenticate

            def without_beacons(*a):
                w.point.beacon_timer.cancel()
                authenticate(*a)
            w.point.authenticate = without_beacons
            await s.until(lambda: s.up, 20)
            w.point.authenticate = authenticate
            w.point.switch_off()
            w.point.switch_on()
            await s.until(lambda: s.joins == 2, 8)

    async def test_message_4_of_new_keys_lost(t):
        """The access point repeats message 3 with the old key, as it does not know that the station has the new one"""
        async with world() as w:
            t.lose_message_4(w)
            w.point.new_pair_keys()
            await w.stations[0].until(lambda: w.point.count["pair keys"] == 2, 20)
            t.assertEqual(w.stations[0].joins, 1)
            await t.exchange(w, w.stations[0], 20000)

    async def test_numbers_of_new_keys_go_on(t):
        """The first frame with the new key has the count of the old one, and then it starts at 1. The vendor firmware does so as an
        access point, if it gives new keys while it sends. All the later frames were old for us then, for good"""
        async with world(trouble=dict(numbers_go_on=100)) as w:
            s, = w.stations
            for n in 2, 3, 4:
                await t.exchange(w, s, 50000)
                w.point.new_pair_keys()
                await s.until(lambda: w.point.count["pair keys"] == n, 20)
            await t.exchange(w, s, 50000)
            t.assertEqual(s.joins, 1)

    async def test_only_we_have_new_keys(t):
        """The access point misses message 4 and neither repeats its question nor throws us out: its frames still come, with the old key,
        and it opens none of ours"""
        async with world() as w:
            s, = w.stations
            await t.exchange(w, s, 20000)
            x, = w.point.stations.values()
            w.trouble.set("no_message_4", 100)
            w.point.new_pair_keys()
            await s.until(lambda: w.point.count["wrong"] or x.waits == "4")
            await asyncio.sleep(0.2)
            w.trouble.set("no_message_4", 0)
            w.point.stop_waiting(x)

            async def ask():
                while True:
                    await w.network.ping(s.ip, 56, 0.5)
            asks = asyncio.create_task(ask())
            await s.until(lambda: s.joins == 2, 10)
            asks.cancel()
            await t.exchange(w, s, 20000)

    async def test_no_beacons_but_data(t):
        """Who gets packets does not need beacons"""
        async with world() as w:
            w.trouble.set("no_beacon", 100)
            for _ in range(60):
                await w.network.ping(w.stations[0].ip, 56, 0.1)
                await asyncio.sleep(0.1)
            t.assertTrue(w.stations[0].up)


class WithTrouble(Tests):
    async def test_on_the_air(t):
        for trouble in (dict(lost_to=20, lost_from=20), dict(unheard_to=20, unheard_from=20), dict(forged=20), dict(behind=5)):
            async with world(trouble=trouble) as w:
                s, = w.stations
                await t.exchange(w, s)
                t.assertEqual(s.joins, 1)
                log("%s: %s" % (trouble, dict(s.count)))

    async def test_in_the_network(t):
        for trouble in dict(drop=3), dict(double=10), dict(swap=10), dict(delay_ms=20, jitter_ms=10):
            async with world(trouble=trouble) as w:
                await t.exchange(w, w.stations[0], 100000)

    async def test_late(t):
        for late in 300, 700:  # the station waits 0.5 s for an answer
            async with world(wait=False, trouble=dict(late_ms=late)) as w:
                s, = w.stations
                if late < 500:
                    await s.until(lambda: s.up, 20)
                else:
                    await asyncio.sleep(6)
                    t.assertFalse(s.up)

    def test_same_seed(t):
        def draws():
            x = Trouble(seed=5)
            x.set("lost_to", 30)
            return [x.hits("lost_to", b"a") for _ in range(100)]
        t.assertEqual(draws(), draws())


class Sockets(Tests):
    """Ordinary sockets of the PC and the station, both ways"""

    async def asyncSetUp(t):
        t.world = world()
        t.w = await t.world.__aenter__()
        t.s = t.w.stations[0]
        sys.modules.pop("sockets", None)  # it belongs to one air
        t.sockets = await in_thread(__import__, "sockets")

    async def asyncTearDown(t):
        t.sockets.control.close()
        await t.world.__aexit__(None, None, None)

    def socket(t, kind=socket.SOCK_STREAM):
        s = t.sockets.Socket(socket.AF_INET, kind)
        s.settimeout(10)
        t.addCleanup(s.close)
        return s

    async def connected(t):
        """A connection that the PC has begun: its socket, and that of the station"""
        listener = t.s.ip_stack.listen(8080)
        s = t.socket()
        await in_thread(s.connect, (t.s.ip, 8080))
        return s, await t.s.until(lambda: t.s.ip_stack.accept(listener) + 1) - 1

    async def test_pc_connects(t):
        s, i = await t.connected()
        t.assertEqual(s.getpeername(), (t.s.ip, 8080))
        t.assertEqual(s.getsockname()[0], PC)
        await in_thread(s.sendall, DATA[:50000])
        t.assertTrue(await t.s.receive_all(i, 50000) == DATA[:50000])
        await t.s.send(i, DATA[:50000])
        t.s.ip_stack.end(i)
        t.assertTrue(await in_thread(read_all, s) == DATA[:50000])

    async def test_station_connects(t):
        server = t.socket()
        server.bind((PC, 0))
        server.listen()
        ip, port = server.getsockname()
        t.assertEqual(ip, PC)
        taken = in_thread(server.accept)
        i = await t.s.connect(ip, port, 50123)
        c, address = await taken
        t.assertEqual(address, (t.s.ip, 50123))
        t.assertEqual(c.getpeername(), address)
        c.close()

    async def test_refused(t):
        s = t.socket()
        with t.assertRaises(ConnectionRefusedError):
            await in_thread(s.connect, (t.s.ip, 81))
        with socket.create_server(("127.0.0.1", 0)) as x:
            port = x.getsockname()[1]
        began = time.monotonic()
        i = await t.s.connect(PC, port, 50001)
        t.assertEqual(t.s.ip_stack.condition(i), station.FAILED)
        t.assertLess(time.monotonic() - began, 1)

    async def test_reset_by_pc(t):
        s, i = await t.connected()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        s.close()
        await t.s.until(lambda: t.s.ip_stack.condition(i) == station.FAILED, 2)

    async def test_pc_closes(t):
        """What comes after close() is answered with RST"""
        s, i = await t.connected()
        s.close()
        await t.s.until(lambda: t.s.ip_stack.ended(i))
        await t.s.send(i, b"is anybody there?")
        await t.s.until(lambda: t.s.ip_stack.condition(i) == station.FAILED, 2)

    async def test_reset_by_station(t):
        s, i = await t.connected()
        await in_thread(s.sendall, b"not read")
        await asyncio.sleep(0.1)
        t.s.ip_stack.close(i)
        with t.assertRaises(ConnectionResetError):
            await in_thread(s.recv, 1)

    async def test_slow_reader(t):
        """Who does not read stops the other side"""
        server = t.socket()
        server.bind((PC, 0))
        await in_thread(server.setsockopt, socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
        server.listen()
        i = await t.s.connect(*server.getsockname(), 50200)
        c, _ = await in_thread(server.accept)
        sent = 0
        for _ in range(300):
            sent += t.s.ip_stack.send(i, DATA, 4096)
            await asyncio.sleep(0.003)
        log("the station got rid of %d KB without a reader" % (sent // 1024))
        t.assertLess(sent, 110000)  # the window of lwIP, the buffer of the station, and 8 KB
        t.s.ip_stack.end(i)
        t.assertEqual(len(await in_thread(read_all, c)), sent)
        c.close()

    async def test_nothing_leaves_the_pc(t):
        for kind, f in (socket.SOCK_STREAM, "connect"), (socket.SOCK_DGRAM, "connect"), (socket.SOCK_DGRAM, "sendto"):
            with t.assertRaises(OSError) as e:
                getattr(t.socket(kind), f)(*([b"x"] if f == "sendto" else []), ("198.51.100.1", 9))
            t.assertEqual(e.exception.errno, errno.ENETUNREACH)
        known = t.sockets.only_known(lambda name: name)
        t.assertEqual((known("pc.test"), known("127.0.0.1")), (PC, "127.0.0.1"))
        with t.assertRaises(socket.gaierror):
            known("a-real-name.org")

    async def test_port_below_1024(t):
        one, two = t.socket(socket.SOCK_DGRAM), t.socket(socket.SOCK_DGRAM)
        await in_thread(one.bind, ("", 53))
        with t.assertRaises(OSError) as e:
            await in_thread(two.bind, ("", 53))
        t.assertEqual(e.exception.errno, errno.EADDRINUSE)
        one.close()
        await asyncio.sleep(0.1)
        await in_thread(two.bind, ("", 53))


if __name__ == "__main__":
    unittest.main()
