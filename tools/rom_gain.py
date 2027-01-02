"""How much smaller the packed Wi-Fi firmware would be if the unpacker could copy from the ROM of the chip.

    python tools/rom_gain.py SOURCE [FIRMWARE.h]

SOURCE: the port of a Pico that runs tools/monitor, the ROM is read from the board and not stored; or a file made with
tools/rom_dump.py read --dump. FIRMWARE.h: found through PICO_SDK_PATH if not given. It only measures, nothing is built
with the result. Prints sizes, no contents of the ROM. Needs liblzma (on a Mac: brew install xz)."""

import argparse, ctypes, ctypes.util, lzma, os, pathlib, re, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import pack, rom_dump

HEADER = "lib/cyw43-driver/firmware/w43439A0_7_95_49_00_combined.h"
# One setting of the encoder for all that is compared here
ENCODER = dict(pack.MODEL, dict_size=pack.FAR, mode=lzma.MODE_NORMAL, nice_len=273, mf=lzma.MF_BT4, depth=1000)


class Options(ctypes.Structure):  # lzma_options_lzma
    _fields_ = [
        ("dict_size", ctypes.c_uint32), ("preset_dict", ctypes.c_char_p), ("preset_dict_size", ctypes.c_uint32),
        ("lc", ctypes.c_uint32), ("lp", ctypes.c_uint32), ("pb", ctypes.c_uint32), ("mode", ctypes.c_int),
        ("nice_len", ctypes.c_uint32), ("mf", ctypes.c_int), ("depth", ctypes.c_uint32), ("reserved", ctypes.c_uint64 * 16),
    ]  # fmt: skip


class Filter(ctypes.Structure):
    _fields_ = [("id", ctypes.c_uint64), ("options", ctypes.c_void_p)]


def library():
    """liblzma or None. The lzma module of Python cannot take a dictionary"""
    for name in (ctypes.util.find_library("lzma"), "/opt/homebrew/lib/liblzma.dylib", "/usr/local/lib/liblzma.dylib"):
        try:
            if name:
                return ctypes.CDLL(name)
        except OSError:
            pass
    return None


def pack_with(lib, data, dictionary):
    """LZMA for the unpacker of pack.py and a dictionary that lies before the data. Checked by unpacking"""
    f = ENCODER
    o = Options(f["dict_size"], dictionary, len(dictionary), f["lc"], f["lp"], f["pb"], f["mode"], f["nice_len"], f["mf"], f["depth"])
    chain = (Filter * 2)(Filter(f["id"], ctypes.cast(ctypes.pointer(o), ctypes.c_void_p)), Filter(2**64 - 1, None))

    def run(name, d, room):
        out, n, read = ctypes.create_string_buffer(room), ctypes.c_size_t(0), ctypes.c_size_t(0)
        sizes = (ctypes.c_size_t(len(d)),) if name == "lzma_raw_buffer_encode" else (ctypes.byref(read), ctypes.c_size_t(len(d)))
        e = getattr(lib, name)(chain, None, d, *sizes, out, ctypes.byref(n), ctypes.c_size_t(room))
        if e:
            raise SystemExit(f"rom_gain.py: {name}() of liblzma failed: {e}")
        return out.raw[: n.value]

    packed = run("lzma_raw_buffer_encode", data, 2 * len(data) + 1000)
    if run("lzma_raw_buffer_decode", packed, len(data)) != data:
        raise SystemExit("rom_gain.py: does not unpack to the same bytes")
    return packed


def measure(firmware, rom):
    """-> sizes, all with one setting of the encoder. now: what pack.py packs; rom: the ROM as it is; rom_calls: with the filter for code applied to it too, which
    the unpacker would have to do while it copies; trained: if the unpacker also learned its probabilities from the ROM"""
    plain = pack.filter_code(firmware, True)
    filtered = pack.filter_code(rom, True, base=rom_dump.START)
    lzma1 = lambda d: len(lzma.compress(d, lzma.FORMAT_RAW, filters=[ENCODER]))
    r = {"now": lzma1(plain), "trained": lzma1(filtered + plain) - lzma1(filtered)}
    lib = library()
    if lib:
        r["rom"] = len(pack_with(lib, plain, rom))
        r["rom_calls"] = len(pack_with(lib, plain, filtered))
    return r


def read_firmware(path):
    text = pathlib.Path(path).read_text()
    length = int(re.search(r"#define CYW43_WIFI_FW_LEN \((\d+)\)", text)[1])
    return bytes.fromhex("".join(re.findall(r"0x([0-9a-fA-F]{2})\b", text.split("};")[0])[:length]))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("source")
    p.add_argument("firmware", nargs="?")
    a = p.parse_args()
    if not a.firmware and "PICO_SDK_PATH" not in os.environ:
        p.error("set PICO_SDK_PATH or give the header of the firmware")
    firmware = read_firmware(a.firmware or pathlib.Path(os.environ["PICO_SDK_PATH"]) / HEADER)
    if pathlib.Path(a.source).is_file():
        rom = pathlib.Path(a.source).read_bytes()
        if len(rom) != rom_dump.SIZE:
            p.error(f"{a.source} has {len(rom)} bytes, a dump of rom_dump.py has {rom_dump.SIZE}")
    else:
        report, rom = rom_dump.read_board(a.source)
        print(f"chip {report['chip']} revision {report['revision']}, radio part {report['radio_fingerprint']}")
        if None in report["crc32"]:
            print(f"{report['crc32'].count(None)} blocks of the ROM do not answer, taken as zeros")
    r = measure(firmware, rom)
    print(f"Wi-Fi firmware: {len(firmware)} bytes")
    for key, text in (
        ("now", "packed as now"),
        ("rom", "with the ROM as a dictionary"),
        ("rom_calls", "the same, code in the ROM filtered too"),
        ("trained", "and probabilities learned from the ROM (estimate)"),
    ):
        if key in r:
            print(f"{r[key]:8} {r[key] - r['now']:+7}  {text}")
    if "rom" not in r:
        print("liblzma was not found, so the sizes with the ROM as a dictionary are missing")


if __name__ == "__main__":
    main()
