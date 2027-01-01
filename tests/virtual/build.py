"""Builds the virtual board, see docs/tests.md:  python3 tests/virtual/build.py [--out FOLDER] [-DNAME=VALUE ...]

With -D go the options of cmake/net.cmake that are numbers, such as -DCYW_NET_SOCKETS=4 and -DCYW_NET_BLOCKS=40, and
-DCYW_NET_HTTP=1. The result is the program `board` in FOLDER, build/virtual without --out, with its two halves chip.bundle and
pico.bundle next to it. Needs clang on a Mac."""

import argparse, concurrent.futures, pathlib, re, subprocess, sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import chip_build

FLAGS = ["clang", "-std=gnu11", "-g", "-O1", "-Wall", "-Wno-unused", "-Wno-format", "-fno-common", "-Werror",
         "-D_FORTIFY_SOURCE=0"]
HALF = [*FLAGS, "-fno-builtin", "-fsanitize=undefined", "-fsanitize-trap=undefined", "-fno-sanitize=alignment"]
SWITCH = ["-fsanitize-coverage=bb,no-prune,trace-pc,trace-loads,trace-stores"]  # see board.h
SDK = ["pico/" + n for n in ("stdlib", "time", "rand", "unique_id", "bootrom", "platform")]
SDK += ["hardware/" + n for n in ("clocks", "dma", "pio", "sync", "watchdog")] + ["malloc", "cyw_gspi.pio"]
PROGRAM = 0x400  # VB_PROGRAM in board.h
F, P = ROOT / "firmware", ROOT / "pico"


def run(*command, **more):
    return subprocess.run([str(c) for c in command], check=True, stdout=subprocess.PIPE, text=True, **more).stdout


def compile_all(out, flags, sources):
    """-> the object files. Each has only its own folder and `flags` to find headers"""
    def one(s):
        o = out / (str(s.relative_to(ROOT) if s.is_relative_to(ROOT) else s.name).replace("/", "_") + ".o")
        run(*flags, *(SWITCH if s.name != "wmac.c" else ()), "-c", s, "-o", o)
        return o
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        return list(pool.map(one, sources))


def scan(flags, sources):
    """The CYW_CALL() and CYW_SHARED() of the chip, as tools/chip_build.py finds them"""
    calls, shared = [], []
    for s in sources:
        found = chip_build.scan(run(*flags, "-E", "-DCYW_SCAN", s), s)
        calls += found[0]
        shared += found[1]
    return calls, shared


def measure(out, flags, headers, items):
    """Sets .size and .count as chip_build.measure(), which asks the compiler of the chip"""
    lines = ["#include <stdio.h>", *(f'#include "{h}"' for h in headers), "int main(void) {"]
    lines += [f'    printf("%zu %zu\\n", sizeof({v.type}), sizeof(char[{v.elements or 1}]));' for v in items]
    (out / "sizes.c").write_text("\n".join([*lines, "}", ""]))
    run(*flags, out / "sizes.c", "-o", out / "sizes")
    for v, line in zip(items, run(out / "sizes").splitlines()):
        v.size, v.count = map(int, line.split())


def chip_calls(headers, calls, room):
    """calls.c: a function for each CYW_CALL() that takes the four words of the mailbox"""
    o = ['#include "calls.h"', *(f'#include "{h}"' for h in headers), f"unsigned long long cyw_arguments[{room // 8 or 1}];", ""]
    for i, (ret, name, args) in enumerate(calls):
        words = [f"(void *)((char *)cyw_arguments + {v.at})" if v.pointer else f"arg[{k}]" for k, v in enumerate(args)]
        o.append(f"{ret} {name}({', '.join(v.host() for v in args) or 'void'});")
        what = f"{name}({', '.join(words)})"
        o.append(f"static uint32_t call_{i}(const uint32_t arg[4]) {{ {f'{what}; return 0;' if ret == 'void' else f'return {what};'} }}")
    o += ["", f"uint32_t (*const chip_calls[])(const uint32_t[4]) = {{{', '.join(f'call_{i}' for i in range(len(calls)))}}};"]
    return "\n".join([*o, f"const uint32_t chip_call_count = {len(calls)};", ""])


def addresses(bundle, calls):
    """Where the Pico finds everything: variables by their place in the segment __DATA, functions by their number"""
    start = int(re.search(r"segname __DATA\n\s+vmaddr (\w+)", run("otool", "-l", bundle))[1], 16)
    found = {m[2]: int(m[1], 16) - start + PROGRAM for m in re.finditer(r"^(\w+) [BDS] _(\w+)$", run("nm", "-g", bundle), re.M)}
    return found | {name: PROGRAM + i for i, (_, name, _) in enumerate(calls)}


def build(out, options):
    made = out / "made"
    for name in SDK:
        header = made / "sdk" / (name + ".h")
        header.parent.mkdir(parents=True, exist_ok=True)
        header.write_text('#pragma once\n#include "%s"\n' % (HERE / "pico/sdk.h"))
    known = {"CYW_NET_BARE": "1", "CYW_NET_TIGHT": "1", "CYW_NET_SIGNALS": "1", "CYW_NET_SOCKETS": "8"} | options
    define = ["-D%s=%s" % x for x in known.items()]
    define_chip = [*define, "-DTIP_SOCKETS=" + known["CYW_NET_SOCKETS"], "-DCYW_PRINTF_NO_FLOAT"]
    if "CYW_NET_BLOCKS" in known:
        define_chip.append("-DTIP_BLOCKS=" + known["CYW_NET_BLOCKS"])
    include = ["-I" + str(ROOT / d) for d in ("include", "pico/sockets", "firmware/wifi")]

    run(*FLAGS, *include, HERE / "board.c", HERE / "bus.c", HERE / "outside.c", "-o", out / "board")
    link = ["clang", "-bundle", "-bundle_loader", out / "board"]

    # The chip
    sources = [F / "sockets/tight.c", *(F / f"ip/{n}.c" for n in ("dhcp", "dns", "ip", "pool", "tcp")),
               *(F / f"wifi/{n}.c" for n in ("key", "wpa_key", "link", "join", "wpa", "ccmp", "tkip"))]
    headers = [P / "sockets/cyw_net_types.h", F / "wifi/link.h"]
    flags = [*HALF, *define_chip, *include, *("-I" + str(d) for d in (HERE / "chip", F / "base", F / "radio")),
             "-include", HERE / "chip/cyw_chip.h", "-Wno-asm-operand-widths"]
    calls, shared = scan(flags, sources)
    measure(made, [*FLAGS, *define, *include], headers, [v for c in calls for v in c[2] if v.pointer] + shared)
    room = chip_build.place(calls)
    (made / "calls.c").write_text(chip_calls(headers, calls, room))
    objects = compile_all(made, flags, [*sources, F / "base/printf.c", HERE / "chip/main.c", HERE / "chip/wmac.c", made / "calls.c"])
    run(*link, *objects, "-o", out / "chip.bundle")

    # The Pico, with the calls that chip_build.py makes from those of the chip
    address = addresses(out / "chip.bundle", calls)
    name, nothing = "cyw_net_chip", bytes(4)  # the board loads the program by itself
    (made / (name + ".h")).write_text(chip_build.c_header(name, headers, False, calls, shared, [], address))
    (made / (name + ".c")).write_text(chip_build.c_source(name, False, {}, nothing, None, calls, shared, address))
    sources = [*(P / f"sockets/{n}.c" for n in ("socket", "others", "wifi", "signal", "places")),
               *(P / f"bus/{n}.c" for n in ("cyw_host", "cyw_program", "cyw_log")), HERE / "pico/sdk.c", made / (name + ".c"),
               ROOT / "tests/net/main.c", ROOT / "tests/net/ops.c"]
    if "CYW_NET_HTTP" in known:
        sources += [P / f"http/{n}.c" for n in ("http", "http_args", "http_conn", "http_helpers", "http_in")]
    flags = [*HALF, *define, *include, *("-I" + str(d) for d in (made, made / "sdk", HERE / "pico", P / "http")), "-Dmain=pico_main", "-Wno-return-type",
             "-include", HERE / "pico/sdk.h"]
    run(*link, *compile_all(made, flags, sources), "-o", out / "pico.bundle")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", type=pathlib.Path, default=ROOT / "build/virtual")
    p.add_argument("-D", action="append", default=[], metavar="NAME=VALUE", dest="options")
    a = p.parse_args()
    try:
        build(a.out.resolve(), dict(o.split("=", 1) for o in a.options))
    except subprocess.CalledProcessError as e:
        sys.exit("%s failed" % " ".join(e.cmd[:1]))
    print(a.out.resolve() / "board")
