"""When our own Wi-Fi client looks for another access point, on the PC: python tests/roam_native.py     needs clang or gcc with sanitizers
firmware/wifi/roam.c as the chip has it, with the access points of roam.c: good, weak, gone, equal, somebody else's, and beacons
that somebody forges. It counts the searches, the channels that are looked at, and the moves."""

from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

with tempfile.TemporaryDirectory() as folder:
    program = Path(folder, "roam")
    subprocess.run(["cc", "-std=gnu11", "-g", "-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-Wall", "-Wextra",
                    "-Wno-sign-compare", "-Werror", ROOT / "tests/roam.c", ROOT / "firmware/wifi/roam.c", "-o", program], check=True)
    subprocess.run([program], check=True)
