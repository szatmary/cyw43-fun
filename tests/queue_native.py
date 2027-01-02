"""Which frame our own access point sends next, on the PC: python tests/queue_native.py     needs clang or gcc with sanitizers
firmware/radio/queue.c as the chip has it: stations that sleep, ask for a frame, wake up or go, frames to everybody after a beacon,
and how many are kept."""

from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

with tempfile.TemporaryDirectory() as folder:
    program = Path(folder, "queue")
    subprocess.run(["cc", "-std=gnu11", "-g", "-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-Wall", "-Wextra",
                    "-Wno-sign-compare", "-Wno-missing-field-initializers", "-Werror", "-DCYW_NET_AP=1", "-I", ROOT / "firmware/radio",
                    ROOT / "tests/queue.c", ROOT / "firmware/radio/queue.c", "-o", program], check=True)
    subprocess.run([program], check=True)
