"""Does an own Bluetooth program work next to the Wi-Fi firmware? The board runs bt_core or bt_core_bt of tests/bt_core.

    python tests/bt_core.py PORT settings.toml [--seconds 10] [--report bt_core.json]

The PC needs Bluetooth and the network of the board; pyserial and bleak. settings.toml has CIRCUITPY_WIFI_SSID and
CIRCUITPY_WIFI_PASSWORD; they are only passed on. Measures Wi-Fi alone, then the Bluetooth connection with and without
Wi-Fi traffic, with the antenna as the firmware sets it, held on Wi-Fi, and held on Bluetooth. Run it with both firmwares.
Put the board near the PC; a PC that uses Wi-Fi at 2.4 GHz itself disturbs the result."""

import argparse, asyncio, json, pathlib, socket, threading, time, tomllib

NAME = "Pico BT core"
LED = "e5b10002-5be0-4c31-8f4b-2d7e519a4343"
TEMPERATURE = "00002a6e-0000-1000-8000-00805f9b34fb"
ANTENNA = ["as the firmware sets it", "held on Wi-Fi", "held on Bluetooth"]


class Board:
    def __init__(b, port):
        import serial

        b.s = serial.Serial(port, 115200, timeout=0.05)
        b.s.reset_input_buffer()

    def ask(b, letters, limit=30):  # -> what the board says, without END
        b.s.write(letters)
        d, end = b"", time.monotonic() + limit
        while not d.replace(b"\r", b"").endswith(b"END\n"):
            if time.monotonic() > end:
                raise SystemExit(f"bt_core.py: the board does not answer: {d[-600:].decode(errors='replace')}")
            d += b.s.read(max(1, b.s.in_waiting))
        d = d.decode(errors="replace").replace("\r", "")[:-4]
        if letters != b"s" and d.strip() != "SYNC":
            print("".join("  " + l + "\n" for l in d.splitlines()), end="", flush=True)
        return d

    def state(b):
        v = [l for l in b.ask(b"s").splitlines() if l.startswith("connected")][0].split()
        return {k: int(x) for k, x in zip(v[::2], v[1::2])}


def speed(ip, way, seconds):  # KB/s, 0 if it fails
    n, t = 0, time.monotonic()
    try:
        with socket.create_connection((ip, 5001), 10) as s:
            s.settimeout(10)
            s.send(way)
            while time.monotonic() - t < seconds:
                n += s.send(bytes(16384)) if way == b"D" else len(s.recv(65536))
    except OSError as e:
        print("  TCP:", e)
        return 0
    return round(n / (time.monotonic() - t) / 1000)


async def find(seconds=15):
    import bleak

    return await bleak.BleakScanner.find_device_by_name(NAME, timeout=seconds)


async def talk(client, board, seconds):
    """Reads and writes as fast as it goes. -> good round trips, wrong answers, error"""
    good = wrong = 0
    end = time.monotonic() + seconds
    try:
        while time.monotonic() < end:
            value = await asyncio.wait_for(client.read_gatt_char(TEMPERATURE), 10)
            bit = bytes([good & 1])
            await asyncio.wait_for(client.write_gatt_char(LED, bit, response=True), 10)
            same = bytes(await asyncio.wait_for(client.read_gatt_char(LED), 10)) == bit
            if int.from_bytes(value, "little") == 4200 and same:
                good += 1
            else:
                wrong += 1
    except Exception as e:  # bleak has other errors on every system
        return good, wrong, f"{type(e).__name__} {e}".strip()
    return good, wrong, ""


async def part(board, ip, seconds, traffic):
    """One connection, with TCP in direction `traffic` or none. -> measurements"""
    import bleak

    r = {"traffic": traffic.decode() or "none", "connected": False}
    got = {}
    t = None
    if traffic:
        t = threading.Thread(target=lambda: got.update(rate=speed(ip, traffic, seconds + 20)), daemon=True)
        t.start()
    before = board.state()
    try:
        d = await find()
        r["found"] = bool(d)
        if d:
            async with bleak.BleakClient(d, timeout=20) as client:
                r["connected"] = True
                before = board.state()
                r["good"], r["wrong"], r["error"] = await talk(client, board, seconds)
                after = board.state()
                r["events"] = after["events"] - before["events"]
                r["missed"] = after["missed"] - before["missed"]
    except Exception as e:
        r["error"] = f"{type(e).__name__} {e}".strip()
    if t:
        await asyncio.to_thread(t.join)
        r["kb_s"] = got.get("rate", 0)
    now = board.state()
    r["antenna_on_wifi"] = round(now["on_wifi"] / max(1, now["looks"]), 3)
    r["antenna_set_back"] = now["set_back"]
    r["bluetooth_cpu_alive"] = bool(now["alive"])
    r["wifi_ok"] = now["wifi_error"] == 0
    return r


def verdict(r):
    if not (r["bluetooth_cpu_alive"] and r["wifi_ok"]):
        return "FAIL"
    if not r["connected"] or r.get("error") or r.get("wrong") or not r.get("good"):
        return "FAIL"
    if r["traffic"] != "none" and not r["kb_s"]:
        return "FAIL"
    return "ok  "


async def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("port")
    p.add_argument("settings")
    p.add_argument("--seconds", type=float, default=10)
    p.add_argument("--report", default="bt_core.json")
    a = p.parse_args()
    settings = tomllib.loads(pathlib.Path(a.settings).read_text())
    b = Board(a.port)
    b.ask(b"=")
    if "FAIL" in b.ask(b"i"):
        raise SystemExit("bt_core.py: no Wi-Fi firmware")
    name, key = settings["CIRCUITPY_WIFI_SSID"], settings["CIRCUITPY_WIFI_PASSWORD"]
    said = b.ask(f"j{name}\n{key}\n".encode(), 40)
    if "FAIL" in said:
        raise SystemExit("bt_core.py: could not join the network")
    ip = said.split("ip ")[1].split()[0]
    alone = {w.decode(): speed(ip, w, a.seconds) for w in (b"D", b"U")}
    print(f"Wi-Fi alone: {alone['D']} KB/s to the board, {alone['U']} KB/s from it", flush=True)
    results = []
    if "FAIL" in b.ask(b"b"):  # only once after each start of the chip
        print("The Bluetooth CPU did not start next to the Wi-Fi firmware.")
    else:
        for w in (b"D", b"U"):
            print(f"  with advertising only: {speed(ip, w, a.seconds)} KB/s {w.decode()}", flush=True)
        for antenna in range(3):
            for traffic in (b"", b"D", b"U"):
                b.ask(str(antenna).encode())  # its counters start again
                r = {"antenna": ANTENNA[antenna]} | await part(b, ip, a.seconds, traffic)
                results.append(r)
                print(verdict(r), *(f"{k}={v}" for k, v in r.items()), flush=True)
                await asyncio.sleep(2)
        b.ask(b"0")
    failed = sum(verdict(r) != "ok  " for r in results)
    pathlib.Path(a.report).write_text(json.dumps({"wifi_alone_kb_s": alone, "parts": results}, indent=1) + "\n")
    print(f"{len(results) - failed} of {len(results)} parts worked")


if __name__ == "__main__":
    asyncio.run(main())
