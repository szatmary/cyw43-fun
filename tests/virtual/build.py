"""Builds the virtual board, see docs/tests.md:  python3 tests/virtual/build.py [--out FOLDER] [-DNAME=VALUE ...]

With -D go the options of cmake/net.cmake that are numbers, such as -DCYW_NET_SOCKETS=4 and -DCYW_NET_BLOCKS=40, and
-DCYW_NET_HTTP=1, -DCYW_NET_MQTT=1, -DCYW_NET_AP=1, -DCYW_NET_MDNS=1, -DCYW_NET_ESPNOW=1 and -DCYW_NET_TLS=1. --tls makes a board with TLS and the program tests/tls instead of tests/net.
Needs MICRO_ECC_PATH, and TLS BEARSSL_PATH. --sanitize: the board ends when memory is used that belongs to nobody, see docs/tests.md. The result is the program `board` in FOLDER, build/virtual without --out, with its two
halves chip.bundle and pico.bundle next to it. Needs clang on a Mac."""

import argparse, concurrent.futures, os, pathlib, re, subprocess, sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import chip_build

FLAGS = ["clang", "-std=gnu11", "-g", "-O1", "-Wall", "-Wno-unused", "-Wno-format", "-fno-common", "-Werror",
         "-D_FORTIFY_SOURCE=0"]
HALF = [*FLAGS, "-fno-builtin", "-fsanitize=undefined", "-fsanitize-trap=undefined", "-fno-sanitize=alignment"]
SANITIZE = ["-fsanitize=address", "-fno-omit-frame-pointer"]  # --sanitize
SWITCH = ["-fsanitize-coverage=bb,no-prune,trace-pc,trace-loads,trace-stores"]  # see board.h
SDK = ["pico/" + n for n in ("stdlib", "time", "rand", "unique_id", "bootrom", "platform")]
SDK += ["hardware/" + n for n in ("clocks", "dma", "pio", "sync", "watchdog", "structs/rosc")] + ["malloc", "cyw_gspi.pio"]
PROGRAM = 0x400  # VB_PROGRAM in board.h
F, P = ROOT / "firmware", ROOT / "pico"


def run(*command, **more):
    return subprocess.run([str(c) for c in command], check=True, stdout=subprocess.PIPE, text=True, **more).stdout


def compile_all(out, flags, sources):
    """-> the object files. Each has only its own folder and `flags` to find headers"""
    def one(s):
        o = out / (str(s.relative_to(ROOT) if s.is_relative_to(ROOT) else s.name).replace("/", "_") + ".o")
        run(*flags, "-c", s, "-o", o)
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


def bearssl(made, more):
    """-> a library that sees only the memory of the chip, so nothing changes over inside"""
    bear = pathlib.Path(os.environ["BEARSSL_PATH"]).resolve()
    made.mkdir(exist_ok=True)
    flags = ["clang", "-std=gnu11", "-O2", "-fno-common", "-w", *more, "-I" + str(bear / "inc")]
    sources = [s for s in (bear / "src").rglob("*.c") if s.name not in ("sysrng.c", "sha2small.c", "aes_common.c", "aes_big_enc.c")]
    objects = compile_all(made, [*flags, "-I" + str(bear / "src"), "-DBR_USE_UNIX_TIME=0", "-DBR_USE_URANDOM=0"], sources)
    run("libtool", "-static", "-no_warning_for_no_symbols", "-o", made / "tls.a", *objects)
    return [bear / "inc", bear / "src"], made / "tls.a"


def curve(made, more):
    """-> micro-ecc, like bearssl()"""
    made.mkdir(exist_ok=True)
    objects = compile_all(made, ["clang", "-std=gnu11", "-O2", "-fno-common", "-w", *more, "-I" + os.environ["MICRO_ECC_PATH"]], [F / "crypto/ecc.c"])
    run("libtool", "-static", "-no_warning_for_no_symbols", "-o", made / "ecc.a", *objects)
    return made / "ecc.a"


def build(out, options, tests_tls, sanitize):
    made, more = out / "made", SANITIZE if sanitize else []
    for name in SDK:
        header = made / "sdk" / (name + ".h")
        header.parent.mkdir(parents=True, exist_ok=True)
        header.write_text('#pragma once\n#include "%s"\n' % (HERE / "pico/sdk.h"))
    known = {"CYW_NET_BARE": "1", "CYW_NET_TIGHT": "1", "CYW_NET_SIGNALS": "1", "CYW_NET_SOCKETS": "8"} | ({"CYW_NET_TLS": "1"} if tests_tls else {}) | options
    tls, mqtt = ("CYW_NET_" + n in known for n in ("TLS", "MQTT"))
    define = ["-D%s=%s" % x for x in known.items()]
    define_chip = [*define, "-DTIP_SOCKETS=" + known["CYW_NET_SOCKETS"], "-DCYW_PRINTF_NO_FLOAT"]
    if "CYW_NET_BLOCKS" in known:
        define_chip.append("-DTIP_BLOCKS=" + known["CYW_NET_BLOCKS"])
    include = ["-I" + str(ROOT / d) for d in ("include", "pico/sockets", "firmware/wifi", "addons/ap", "addons/mdns", "addons/espnow")]
    library = [curve(made / "curve", more)]
    include.append("-I" + os.environ["MICRO_ECC_PATH"])

    run(*FLAGS, *more, *include, *("-I" + str(F / d) for d in ("radio", "base")),
        *(HERE / (n + ".c") for n in ("board", "bus", "mac", "outside")), "-o", out / "board")
    link = ["clang", *more, "-bundle", "-bundle_loader", out / "board"]

    # The chip
    sources = [F / "sockets/tight.c", F / "sockets/clock.c", *(F / f"ip/{n}.c" for n in ("dhcp", "dns", "ip", "pool", "tcp", "time")),
               *(F / f"wifi/{n}.c" for n in ("key", "wpa_key", "link", "join", "parts", "wpa", "wpa_parts", "ccmp", "tkip", "cmac",
                                            "kdf", "protect", "query", "sae", "sae_curve", "sae_join", "sae_work")),
               F / "base/side.c", *(F / f"crypto/{n}.c" for n in ("sha256", "sha256_rom", "monocypher"))]
    headers = [P / "sockets/cyw_net_types.h", F / "wifi/link.h"]
    if tls:
        bear, more_library = bearssl(made / "bearssl", more)
        include += ["-I" + str(F / "tls"), *("-I" + str(d) for d in bear)]
        define_chip += ["-DTIP_SHARE_PARTS=2", "-DTIP_RECORD=13"]
        sources += [*(F / f"sockets/{n}.c" for n in ("tls_work", "tls_tight")),
                    *(F / f"tls/{n}.c" for n in ("tls_client", "certificates", "ec", "rsa", "key", "aead", "tls_record", "rom_crypto")),
                    F / "crypto/hash.c", F / "crypto/monocypher-ed25519.c"]
        library.append(more_library)
    sources += [F / "sockets/ping.c"] if mqtt else []
    if "CYW_NET_AP" in known:
        sources += [F / "wifi/ap.c", F / "wifi/wpa_ap.c", *(ROOT / f"addons/ap/{n}.c" for n in ("chip/ap_tight", "dhcp_server", "dns_server"))]
    if "CYW_NET_MDNS" in known:
        sources += [ROOT / f"addons/mdns/{n}.c" for n in ("mdns", "chip/mdns", "chip/mdns_tight")]
        headers += [ROOT / "addons/mdns/mdns_types.h"]
    if "CYW_NET_ESPNOW" in known:
        sources += [ROOT / "addons/espnow/chip/espnow.c"]
        headers += [ROOT / "addons/espnow/espnow_types.h"]
    flags = [*HALF, *more, *define_chip, *include, *("-I" + str(d) for d in (HERE / "chip", F / "base", F / "radio", F / "crypto")),
             "-include", HERE / "chip/cyw_chip.h", "-Wno-asm-operand-widths"]
    calls, shared = scan(flags, sources)
    measure(made, [*FLAGS, *define, *include], headers, [v for c in calls for v in c[2] if v.pointer] + shared)
    room = chip_build.place(calls)
    (made / "calls.c").write_text(chip_calls(headers, calls, room))
    objects = compile_all(made, [*flags, *SWITCH], [*sources, *(F / f"radio/{n}.c" for n in ("wmac", "doze", "queue", "cyw_rx", "cyw_ccmp")), F / "base/printf.c",
                                                   F / "base/div64.c", HERE / "chip/main.c", HERE / "chip/radio.c", made / "calls.c"])
    run(*link, *objects, *library, "-o", out / "chip.bundle")

    # The Pico, with the calls that chip_build.py makes from those of the chip
    address = addresses(out / "chip.bundle", calls)
    name, nothing = "cyw_net_chip", bytes(4)  # the board loads the program by itself
    (made / (name + ".h")).write_text(chip_build.c_header(name, headers, False, calls, shared, [], address))
    (made / (name + ".c")).write_text(chip_build.c_source(name, False, {}, nothing, None, calls, shared, address))
    sources = [*(P / f"sockets/{n}.c" for n in ("socket", "wifi", "signal", "places")),
               *(P / f"bus/{n}.c" for n in ("cyw_host", "cyw_program", "cyw_idle", "cyw_log")), P / "random/random.c", F / "crypto/monocypher.c", HERE / "pico/sdk.c", made / (name + ".c")]
    sources += [ROOT / "tests/tls/main.c"] if tests_tls else [ROOT / "tests/net/main.c", ROOT / "tests/net/ops.c"]
    sources += [P / "tls/tls.c", P / "tls/tls_put.c"] if tls else []
    if "CYW_NET_HTTP" in known:
        sources += [P / f"http/{n}.c" for n in ("http_args", "http_conn", "http_helpers", "http_in")]
    if "CYW_NET_AP" in known:
        sources += [ROOT / "addons/ap/ap.c", ROOT / "addons/ap/ap_bare.c"]
    if "CYW_NET_MDNS" in known:
        sources += [ROOT / "addons/mdns/mdns_pico.c", ROOT / "tests/net/mdns_ops.c"]
    if "CYW_NET_ESPNOW" in known:
        sources += [ROOT / "addons/espnow/espnow_bare.c", ROOT / "tests/net/espnow_ops.c"]
    if mqtt:
        sources += [P / f"mqtt/{n}.c" for n in ("mqtt", "mqtt_args", "mqtt_conn", "mqtt_in")]
        sources += [] if tests_tls else [ROOT / "tests/net/mqtt_ops.c"]
    flags = [*HALF, *more, *define, *include, *("-I" + str(d) for d in (made, made / "sdk", HERE / "pico", P / "http", P / "mqtt", P / "tls", P / "random")), "-Dmain=pico_main", "-Wno-return-type", "-Wno-macro-redefined", "-Wno-deprecated-declarations",
             "-include", HERE / "pico/sdk.h"]
    objects = compile_all(made, [*flags, *SWITCH], sources)
    # As --wrap=net_others and --wrap=net_look_at of the linker for the Pico, which the one of a Mac does not have
    objects += compile_all(made, [*flags, *SWITCH, "-Dnet_others=__real_net_others"], [P / "sockets/others.c"])
    objects += compile_all(made, [*flags, *SWITCH, "-D__wrap_net_others=net_others", "-D__real_net_look_at=net_look_at"], [ROOT / "tests/limit.c"])
    if "CYW_NET_HTTP" in known:
        objects += compile_all(made, [*flags, *SWITCH, "-Dnet_look_at=__wrap_net_look_at"], [P / "http/http.c"])
    run(*link, *objects, "-o", out / "pico.bundle")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", type=pathlib.Path, default=ROOT / "build/virtual")
    p.add_argument("-D", action="append", default=[], metavar="NAME=VALUE", dest="options")
    p.add_argument("--tls", action="store_true", help="with TLS, and tests/tls as its program")
    p.add_argument("--sanitize", action="store_true", help="with AddressSanitizer: an access outside of a variable ends the board")
    a = p.parse_args()
    try:
        build(a.out.resolve(), dict(o.split("=", 1) for o in a.options), a.tls, a.sanitize)
    except subprocess.CalledProcessError as e:
        sys.exit("%s failed" % " ".join(e.cmd[:1]))
    print(a.out.resolve() / "board")
