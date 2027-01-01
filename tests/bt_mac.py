"""Pairs a Mac with tests/wifi_bt on a board. macOS shows its dialog, so a person has to be there.
Not run yet.

On the serial port of the board: 1 b f a (shows a passkey, starts, forgets old devices, advertises). Then
    pip install bleak
    python tests/bt_mac.py discovery    only finds the service, no dialog
    python tests/bt_mac.py refused      press Cancel in the dialog: the protected value must stay closed
    python tests/bt_mac.py paired       type the passkey that the board prints
    python tests/bt_mac.py bonded       later, also after a reset of the board: must work without a dialog
Forget the device in the Bluetooth settings of the Mac before pairing once more.
"""

import asyncio
import sys
import time

from bleak import BleakClient, BleakScanner
from bleak.exc import BleakError

NAME = "cyw43-fun"
SERVICE, INPUT, OUTPUT, SECRET = (f"6e40000{i}-b5a3-f393-e0a9-e50e24dcca9e" for i in range(1, 5))
DIALOG_SECONDS = 240
begin = time.monotonic()


def say(text):
    print(f"[{time.monotonic() - begin:6.1f} s] {text}", flush=True)


async def find():
    device = await BleakScanner.find_device_by_filter(lambda d, a: a.local_name == NAME and SERVICE in a.service_uuids, timeout=30)
    assert device, f"no {NAME} with the service"
    say(f"found {device}")
    return device


async def protected(client):
    """Writes the value that needs pairing. CoreBluetooth answers after the dialog"""
    await asyncio.wait_for(client.write_gatt_char(SECRET, b"hidden", response=True), DIALOG_SECONDS)
    value = bytes(await client.read_gatt_char(SECRET))
    assert value == b"hidden", value
    say("the protected value is written and read")


async def echo(client):
    got = asyncio.Queue()
    await client.start_notify(OUTPUT, lambda _, data: got.put_nowait(bytes(data)))
    for n in (1, 20, 100, 180):
        text = bytes(97 + i % 26 for i in range(n))
        await client.write_gatt_char(INPUT, text, response=True)
        assert await asyncio.wait_for(got.get(), 5) == text, n
    say("4 values came back as notifications")


async def main(what):
    async with BleakClient(await find()) as client:
        assert client.services.get_characteristic(SECRET), "the protected characteristic is missing"
        say(f"connected, MTU {client.mtu_size}")
        if what == "discovery":
            return
        if what == "refused":
            say("press Cancel in the dialog")
            try:
                await protected(client)
            except BleakError as e:
                say(f"refused: {e}")
                return
            raise AssertionError("the value is open without pairing")
        say("type the passkey of the board in the dialog" if what == "paired" else "there must be no dialog")
        t = time.monotonic()
        await protected(client)
        assert what == "paired" or time.monotonic() - t < 5, "this took so long that there was a dialog"
        await echo(client)


if len(sys.argv) != 2 or sys.argv[1] not in ("discovery", "refused", "paired", "bonded"):
    sys.exit(__doc__)
asyncio.run(main(sys.argv[1]))
say("ok: " + sys.argv[1])
