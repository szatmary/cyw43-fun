"""At which rate our own firmware sends, on the PC: python tests/rate_native.py     needs clang or gcc with sanitizers
firmware/radio/rate.c as the chip has it, over links from near to almost gone, alone and with others on the channel. The time for a
frame must be near that of the best single rate, and not above that of 24 Mb/s first, then 6 and 1, as it was before."""

from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

with tempfile.TemporaryDirectory() as folder:
    program = Path(folder, "rate")
    subprocess.run(["cc", "-std=gnu11", "-g", "-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-Wall", "-Wextra",
                    "-Wno-sign-compare", "-Werror", "-I", ROOT / "firmware/radio", ROOT / "tests/rate.c", ROOT / "firmware/radio/rate.c",
                    "-lm", "-o", program], check=True)
    subprocess.run([program], check=True)
