"""The random numbers of the Pico, pico/random, on the PC: python tests/random_native.py     needs clang or gcc with sanitizers
With oscillators of an RP2040 that work, stand still, stop or nearly always say the same."""

from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

with tempfile.TemporaryDirectory() as folder:
    program = Path(folder, "random")
    subprocess.run(["cc", "-std=gnu11", "-g", "-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-Wall", "-Wextra",
                    "-Werror", f"-I{ROOT / 'tests/random'}", f"-I{ROOT / 'pico/random'}", ROOT / "pico/random/random.c",
                    ROOT / "firmware/crypto/monocypher.c", ROOT / "tests/random/random.c", "-o", program], check=True)
    subprocess.run([program], check=True)
print("ok")
