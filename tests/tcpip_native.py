"""Tests the TCP/IP of firmware/ip on this PC, without a board: python tests/tcpip_native.py.

Single segments (tcpip/states.c), DHCP, DNS and the time (tcpip/services.c), the end of connections with
TLS in sockets/tight.c (tcpip/close.c), random segments (tcpip/fuzz.c), the shared memory with all sockets busy
(tcpip/pool.c), and whole connections through a simulated network, with itself and with lwIP on the other side
(tcpip/sim.c). Everything random starts from a number, so it can be repeated. Needs a C compiler with sanitizers, and PICO_SDK_PATH
for lwIP. --long MINUTES runs new random cases for so long."""

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE, TCPIP = ROOT / "tests/tcpip", ROOT / "firmware/ip"
LWIP = Path(os.environ.get("PICO_SDK_PATH", "")) / "lib/lwip/src"
WORKERS = 3
BIG = ["-DTIP_SOCKETS=16", "-DTIP_LENT=128", "-DTIP_WINDOW=44", "-DTIP_BLOCKS=170", "-DTIP_SENDING=128"]
LENT = "-DTIP_LENT=16"  # as with the vendor firmware
LEAST, ALL = "-DTIP_BLOCKS=TIP_BLOCKS_LEAST", "-DTIP_BLOCKS=276"  # the fewest blocks, and about as many as a board has


def parallel(f, jobs):
    with ThreadPoolExecutor(WORKERS) as pool:
        return list(pool.map(f, jobs))


def compile(out, *arguments):
    subprocess.run(["cc", "-std=gnu11", "-g", "-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=all", *arguments,
                    "-o", folder / out], check=True)


def setUpModule():
    global temporary, folder
    temporary = tempfile.TemporaryDirectory()
    folder = Path(temporary.name)
    ours = ["-Wall", "-Wextra", "-Wno-sign-compare", "-Wno-missing-field-initializers", "-Wno-unused-function", "-Werror",
            "-DTIP_ASKERS=2", f"-I{TCPIP}"]
    library, sources = ["-shared", "-fPIC"], sorted(TCPIP.glob("*.c"))
    lwip = ["-Wno-macro-redefined", "-Wno-address", *library, f"-I{ROOT / 'firmware/lwip'}", f"-I{ROOT / 'pico/sockets'}",
            f"-I{LWIP / 'include'}", HERE / "lwip_endpoint.c", LWIP / "netif/ethernet.c",
            *(LWIP / f"core/{f}.c" for f in ("init", "def", "dns", "inet_chksum", "ip", "mem", "memp", "netif", "pbuf", "tcp",
              "tcp_in", "tcp_out", "timeouts", "udp", "ipv4/dhcp", "ipv4/etharp", "ipv4/icmp", "ipv4/ip4", "ipv4/ip4_addr"))]
    parallel(lambda job: compile(*job), [
        ("states", *ours, "-DTIP_NETS=2", *sources, HERE / "states.c"),
        ("states_lent", *ours, LENT, "-DTIP_NETS=2", *sources, HERE / "states.c"),
        ("close", *ours, "-Wno-unused-parameter", "-Wno-pointer-to-int-cast", "-DTIP_SHARE_PARTS=2", "-DCYW_NET_TIGHT",
         "-DCYW_NET_TLS", "-DCYW_NET_MQTT", f"-I{HERE / 'chip'}", f"-I{ROOT / 'firmware/base'}", f"-I{ROOT / 'pico/sockets'}", *sources,
         ROOT / "firmware/sockets/ping.c", HERE / "close.c"),
        ("services", *ours, *sources, HERE / "services.c"), ("fuzz", *ours, *sources, HERE / "fuzz.c"),
        ("fuzz_lent", *ours, LENT, *sources, HERE / "fuzz.c"),
        ("pool", *ours, *sources, HERE / "pool.c"), ("pool_lent", *ours, LENT, *sources, HERE / "pool.c"),
        ("pool_records", *ours, "-DTIP_RECORD=13", *sources, HERE / "pool.c"),
        ("states_all", *ours, ALL, "-DTIP_NETS=2", *sources, HERE / "states.c"),  # with the fewest its windows are too small
        *((f"{name}_{end}", *ours, blocks, *more, *sources, HERE / f"{name.split('_')[0]}.c")
          for end, blocks in (("least", LEAST), ("all", ALL))
          for name, *more in (("fuzz",), ("pool",), ("pool_records", "-DTIP_RECORD=13"))),
        ("pool_records_many", *ours, "-DTIP_RECORD=13", "-DTIP_BLOCKS=120", *sources, HERE / "pool.c"),  # several records always have memory
        ("lent", *ours, LENT, *library, *sources, HERE / "tip_endpoint.c"),
        ("sim", *ours, HERE / "sim.c"), ("small", *ours, *library, *sources, HERE / "tip_endpoint.c"),
        ("big", *ours, *library, *BIG, *sources, HERE / "tip_endpoint.c"),
        ("lwip", f"-I{HERE / 'pc'}", *lwip),                  # like a PC
        ("lwip_chip", f"-I{ROOT / 'tests/mdns'}", *lwip)])    # with the lwipopts.h of the chip
    for name in ("small", "big"):  # the same file loaded twice would be only one
        shutil.copy(folder / name, folder / (name + "_2"))


def tearDownModule():
    temporary.cleanup()


def run(program, *arguments):
    """Gives what it says if it fails"""
    p = subprocess.run([folder / program, *map(str, arguments)], capture_output=True, text=True)
    return p.returncode and "%s\n%s" % (" ".join(map(str, (program, *arguments))), (p.stdout + p.stderr)[-3000:])


def simulate(a, b, **options):
    return run("sim", folder / a, folder / b, "limit_s=40000", *("%s=%s" % x for x in options.items()))


def random_case(r):
    a = r.choice(["small", "small", "lent", "big", "lwip", "lwip_chip"])
    b = r.choice(["small_2", "small_2", "big_2", "lwip"]) if a in ("small", "lent", "big") else "small_2"
    at_once = r.choice([1, 1, 3, 7])
    loss = r.choice([0, 0, 100, 500, 1000])
    most = r.choice([0, 10, 3000, 60000] + [300000] * (loss < 1000))
    slow = r.choice([0, 0, 1, 300])
    size = lambda: min(r.choice([0, 5, 2000, most]), 3000 if slow == 1 else 300000)
    return a, b, dict(seed=r.randrange(1, 10 ** 9), loss=loss, doubles=r.choice([0, 0, 300, 2000]) if at_once < 5 else 0,
                      reorder=r.choice([0, 0, 500, 3000]), damage=r.choice([0, 0, 200]), delay_us=r.choice([100, 2000, 40000]),
                      kbit=r.choice([1000, 20000, 50000]), flows=r.choice([1, at_once, at_once * 3, at_once * 12]),
                      at_once=at_once, up=size(), down=size(), vary=r.choice([0, 1]), slow=slow,
                      wrap=r.choice([0, 20000, 100000]), hurry=r.choice([0, 0, 1]))


class TcpIp(unittest.TestCase):
    def all_good(self, results):
        bad = [x for x in results if x]
        if bad:
            self.fail("%d of %d failed\n%s" % (len(bad), len(results), "\n".join(bad[:5])))

    def test_single_segments(self):
        self.all_good([run(p) for p in ("states", "states_lent", "states_all")])

    def test_services(self):
        """DHCP and DNS"""
        self.all_good([run("services")])

    def test_close_with_tls(self):
        self.all_good([run("close")])

    def test_random_packets(self):
        self.all_good(parallel(lambda seed: run(("fuzz", "fuzz_lent", "fuzz_least", "fuzz_all")[seed % 4], 1000000, seed), range(1, 9)))

    def test_shared_memory(self):
        self.all_good(parallel(lambda c: run(c[0], 500000, c[1]),
                               [(p + end, s) for p, end in (("pool", ""), ("pool_lent", ""), ("pool_records", ""), ("pool_records_many", ""), ("pool", "_least"), ("pool", "_all"),
                                                            ("pool_records", "_least"), ("pool_records", "_all")) for s in range(1, 13)]))

    def test_random_connections(self):
        r = random.Random(1)
        self.all_good(parallel(lambda c: simulate(c[0], c[1], **c[2]), [random_case(r) for _ in range(250)]))

    def test_each_segment_lost(self):
        """Small transfers, each time with another segment with data missing"""
        self.all_good(parallel(lambda c: simulate("small", c[0], up=20000, down=20000, lose_data=c[1]),
                               [(b, n) for b in ("small_2", "lwip") for n in range(1, 31)]))

    def test_both_send_again(self):
        """Once neither side used the ACKs of the other after both timers ran out"""
        self.all_good([simulate("small", "small_2", seed=999465663, loss=500, doubles=2000, damage=200, delay_us=40000,
                                kbit=50000, up=60000, down=60000, slow=300, wrap=100000)])

    def test_both_at_once(self):
        self.all_good(parallel(lambda seed: simulate("small", "small_2", together=1, up=5000, down=5000, seed=seed,
                                                     loss=500 * (seed % 2)), range(1, 41)))

    def test_many_connections(self):
        """One after the other and several at once. Nothing may be left of them"""
        self.all_good(parallel(lambda b: simulate("small", b, flows=3000, at_once=6, up=300, down=700, loss=50),
                               ["small_2", "lwip"]))

    def test_full_pool(self):
        """Some readers stand still, the others go on"""
        self.all_good(parallel(lambda c: simulate(c[0], c[1], flows=6, at_once=6, up=30000, down=30000, stuck=c[2]),
                               [(a, b, n) for a in ("small", "lent") for b in ("small_2", "lwip") for n in (1, 3, 5)]))


def long(minutes):
    setUpModule()
    first, end, n, bad = random.randrange(10 ** 6), time.time() + minutes * 60, 0, 0
    while time.time() < end:
        seeds = range(first + n, first + n + 30)
        results = parallel(lambda s: run("fuzz_lent" if s % 2 else "fuzz", 1000000, s) if s % 5 == 0 else
                           run("pool_lent" if s % 2 else "pool", 1000000, s) if s % 5 == 1 else
                           (lambda c: simulate(c[0], c[1], **c[2]))(random_case(random.Random(s))), seeds)
        n += len(results)
        for x in filter(None, results):
            bad += 1
            print(x, flush=True)
    print("%d cases from number %d on, %d failed" % (n, first, bad))
    tearDownModule()
    sys.exit(bad > 0)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--long"]:
        long(float(sys.argv[2]))
    unittest.main()
