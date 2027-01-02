"""Each image that a build packed, unpacked on a PC by the code that unpacks it on the board:

    python tests/packed.py BUILD_FOLDER...

tools/chip_build.py and tools/wifi_firmware.py leave a file *.chip.packed or *.pico.packed next to what they build, with the
packed bytes and the bytes that have to come out. Needs a C compiler with sanitizers."""

from pathlib import Path
import sys
import tempfile

import unpackers

ROUNDS = 20  # of damage


def main():
    files = sorted(f for folder in sys.argv[1:] for f in Path(folder).rglob("*.packed"))
    if not files:
        raise SystemExit("packed.py: no packed image in " + " ".join(sys.argv[1:]))
    with tempfile.TemporaryDirectory() as t:
        exe = unpackers.build(t)
        for f in files:
            name, who = f.name.split(".")[:2]
            if who == "chip":
                unpackers.chip(exe, f, ROUNDS)
            else:
                header, image = 12, f.with_name(f"{name}.bin").stat().st_size
                packed = int.from_bytes(f.read_bytes()[:4], "little")
                unpackers.pico(exe, f, ROUNDS, f.stat().st_size - header - packed - image)
    print(f"{len(files)} packed images unpack to the right bytes, {sum('.pico.' in f.name for f in files)} of them on the Pico")


if __name__ == "__main__":
    main()
