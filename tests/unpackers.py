"""The unpacker of the chip and that of the Pico, compiled for a PC from tests/unpack.c and tests/unpack_host.c. They unpack
an image whole, damaged and cut off, and compare with the bytes that have to come out. For offline.py and packed.py."""

from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
GCC = ["gcc", "-std=c11", "-O2", "-Wall", "-Werror", "-fsanitize=address,undefined", "-fno-sanitize-recover=all"]
PICO = ["-DCYW_FIRMWARE_COMPRESSED=1", "-Itests/mock", "-Iinclude", "-Ipico/bus"]


def build(folder):
    """-> the programs of who unpacks: "chip" and "pico" """
    exe = {"chip": Path(folder) / "unpack", "pico": Path(folder) / "unpack_host"}
    subprocess.run([*GCC, "tests/unpack.c", "-o", exe["chip"]], cwd=ROOT, check=True)
    subprocess.run([*GCC, *PICO, "tests/unpack_host.c", "-o", exe["pico"]], cwd=ROOT, check=True)
    return exe


def chip(exe, file, rounds):
    """file: as pack.keep() writes it. rounds: of damage"""
    subprocess.run([exe["chip"], file, str(rounds)], check=True, stdout=subprocess.DEVNULL)


def pico(exe, file, rounds, moved):
    """moved: bytes at the end of the plain image that are its list of moved words. They are not packed"""
    subprocess.run([exe["pico"], file, str(rounds), str(moved)], check=True, stdout=subprocess.DEVNULL)
