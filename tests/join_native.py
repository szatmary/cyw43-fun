"""Joining a Wi-Fi network on the PC, without a board: python tests/join_native.py     needs clang or gcc with sanitizers
firmware/wifi as the chip has it, with WPA2 and with WPA3 (without its curve), against an access point and random frames of join/join.c:
frames that are too short, without encryption, in pieces, repeated or out of order, and aggregates of 802.11n
whose frames get lost and come again behind later ones. And whether both find back to each other when
frames get lost, the access point starts again, gives new keys or has no beacons. --long MINUTES runs new random cases for so long."""

from pathlib import Path
import random
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
WIFI = ROOT / "firmware/wifi"

with tempfile.TemporaryDirectory() as folder:
    program = Path(folder, "join")
    # object-size: a frame has less memory here than its type, so that the sanitizer sees what reads behind it
    subprocess.run(["cc", "-std=gnu11", "-g", "-O1", "-fsanitize=address,undefined", "-fno-sanitize=object-size",
                    "-fno-sanitize-recover=all", "-Wall", "-Wextra", "-Wno-sign-compare", "-Werror", "-DCYW_NET_BARE=1",
                    "-DWPA_OF_TEST", "-DMAC_AES_OF_TEST", f"-I{ROOT / 'tests/join'}", f"-I{WIFI}", f"-I{ROOT / 'firmware/radio'}",
                    *(WIFI / f"{name}.c" for name in ("join", "parts", "wpa", "wpa_parts", "wpa_key", "ccmp", "tkip", "block", "cmac", "kdf", "protect", "query",
                                                    "sae", "sae_join", "sae_work")), ROOT / "tests/join/join.c", ROOT / "tests/sha256_blocks.c",
                    *(ROOT / f"firmware/crypto/{name}.c" for name in ("sha256", "monocypher")), f"-I{ROOT / 'firmware/crypto'}",
                    "-o", program], check=True)

    def run(seed):
        p = subprocess.run([program, "300000", str(seed)], capture_output=True, text=True, errors="replace")
        if p.returncode:
            sys.exit(f"join 300000 {seed}\n{p.stdout[-500:]}{p.stderr[-3000:]}")

    for seed in range(1, 4):
        run(seed)
    if "--long" in sys.argv:
        end = time.monotonic() + 60 * float(sys.argv[sys.argv.index("--long") + 1])
        while time.monotonic() < end:
            run(random.randrange(1, 1 << 31))
print("ok")
