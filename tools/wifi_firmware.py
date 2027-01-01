"""The Wi-Fi firmware from your copy of pico-sdk with our loader in it: python wifi_firmware.py FIRMWARE.h OUT.h --gcc GCC
With --pack it is stored packed, and the chip unpacks it. The result contains the firmware and must not be published."""

import argparse, hashlib, pathlib, re, struct, sys
import pack

SDK = pathlib.Path(__file__).resolve().parent.parent
# By fingerprint. JUMP: where the start of the firmware goes over to its idle loop. PRINT: a debug print, its room is ours.
# The others: firmware/vendor/firmware.h
KNOWN = {
    # 7.95.49, w43439A0_7_95_49_00_combined.h
    "dda7d2527e1cc9b1ebdd107d46932643617f6e83040f24cba722cbb0ded8c4a8": dict(
        JUMP=0x1F94, PRINT=0x1988, FREE_LIST=0x16000, TO_HOST=0x15D0C, WL=0x15DAC
    ),
    # 7.95.61 with Bluetooth, wb43439A0_7_95_49_00_combined.h. All variables lie 0x1a0c higher
    "5555e0261da2610a500d68c18d895cace0152bbefbf76f4aa683ebce77e3d7eb": dict(
        JUMP=0x2248, PRINT=0x1994, FREE_LIST=0x17A0C, TO_HOST=0x17718, WL=0x177B8
    ),
}
IDLE = 0x80B4F4
TO_HOST_ROM = 0x80F6E1  # the function in TO_HOST
LOADER, MAILBOX, PRINT_END = 0x1A00, 0x1B40, 0x1B90


def branch(at, to):
    """b.w"""
    d = to - (at + 4)
    s, i1, i2 = d < 0, d >> 23 & 1, d >> 22 & 1
    return struct.pack(
        "<HH",
        0xF000 | s << 10 | d >> 12 & 0x3FF,
        0x9000 | (1 ^ i1 ^ s) << 13 | (1 ^ i2 ^ s) << 11 | d >> 1 & 0x7FF,
    )


p = argparse.ArgumentParser(description=__doc__)
p.add_argument("firmware", type=pathlib.Path)
p.add_argument("out", type=pathlib.Path)
p.add_argument("--gcc", default="arm-none-eabi-gcc")
p.add_argument("--pack", action="store_true")
a = p.parse_args()

text = a.firmware.read_text()
image = bytearray(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})\b", text.split("};")[0]))
length = {k: int(v) for k, v in re.findall(r"#define (CYW43_\w+_LEN) \((\d+)\)", text)}
newer = re.search(r"static const unsigned char (\w+_clm)\[.*", text, re.S)  # a newer cyw43-driver has two arrays
at = KNOWN.get(hashlib.sha256(image[: length.get("CYW43_WIFI_FW_LEN")]).hexdigest())
if not at:
    sys.exit(f"cyw43-fun: {a.firmware} is not a Wi-Fi firmware that programs with WIFI are made for (7.95.49, or 7.95.61 with Bluetooth).")
JUMP, PRINT = at["JUMP"], at["PRINT"]
assert image[JUMP : JUMP + 4] == branch(JUMP, IDLE)
assert image[PRINT : PRINT + 4] == b"\x2d\xe9\xf0\x4f"  # push {r4-r11, lr}
assert struct.unpack_from("<I", image, at["TO_HOST"])[0] == TO_HOST_ROM

out = a.out.resolve().parent
out.mkdir(parents=True, exist_ok=True)
defines = [f"-D{k}={at[k]:#x}" for k in ("FREE_LIST", "TO_HOST", "WL")]
loader = pack.build(a.gcc, out, "loader", "-Os", *defines, f"-T{SDK / 'firmware/vendor/loader.ld'}", SDK / "firmware/vendor/loader.c")

image[PRINT : PRINT + 2] = b"\x70\x47"  # bx lr
image[LOADER:PRINT_END] = loader + bytes(PRINT_END - LOADER - len(loader))
image[JUMP : JUMP + 4] = branch(JUMP, LOADER)
host = ""
if a.pack:
    plain = bytes(image[: length["CYW43_WIFI_FW_LEN"]])
    packed, code, code_bytes, job = pack.firmware(plain, a.gcc, out)
    packed += plain[plain.rindex(b"Version: ") :]  # cyw43-driver looks for it at the end
    clm = image[len(plain) + 511 & ~511 :]
    image = packed + bytes(-len(packed) % 512) + clm if clm else packed
    length["CYW43_WIFI_FW_LEN"] = len(packed)
    host = '#include "cyw/program.h"\n' + pack.c_unpacker(f"cyw_firmware + {code}", code_bytes, job)
    print(f"Wi-Fi firmware: {len(plain)} bytes, packed {len(packed)}")
if newer:
    rest = re.sub(r"(#define cyw43_chipset_firmware_blob) \w+", r"\1 cyw_firmware", newer[0])
    rest = re.sub(r"(#define CYW43_WIFI_FW_LEN) \(\d+\)", rf"\1 ({length['CYW43_WIFI_FW_LEN']})", rest)
else:
    rest = "".join(f"#define {k} ({v})\n" for k, v in length.items())
    rest += "const uintptr_t fw_data = (uintptr_t)&cyw_firmware[0];\n"
a.out.write_text(
    "// Made by cyw43-fun/tools/wifi_firmware.py. Contains the Wi-Fi firmware, do not publish.\n"
    f"static const unsigned char cyw_firmware[] CYW43_RESOURCE_ATTRIBUTE = {{\n{pack.c_array(image)}\n}};\n{rest}{host}"
)
