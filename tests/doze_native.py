"""When the receiver sleeps between beacons, on the PC: python tests/doze_native.py     needs clang or gcc with sanitizers
firmware/radio/doze.c as the chip has it, with the access point of doze.c: beacons that come late or not at all, a clock that
goes wrong or starts again at 0, packets that wait, broadcasts, and beacons that are cut off."""

from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

with tempfile.TemporaryDirectory() as folder:
    program = Path(folder, "doze")
    subprocess.run(["cc", "-std=gnu11", "-g", "-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-Wall", "-Wextra",
                    "-Wno-sign-compare", "-Werror", ROOT / "tests/doze.c", ROOT / "firmware/radio/doze.c", "-o", program], check=True)
    subprocess.run([program], check=True)
