#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Source lines for the crash reports of the Pico, which has only addresses

python tools/where.py BUILD < LOG      BUILD: the build folder of exactly the program that crashed
python tools/where.py BUILD "[chip] crashed at 0x1234: ..."
python tools/where.py BUILD 0x1234     if BUILD has one program only
"""
import json
import re
import sys
from pathlib import Path


def find(lines, address):
    """-> (file:line, start of the function), or None"""
    last = None
    for row in lines:
        if row[0] > address:
            break
        last = row
    if not last or not last[2]:
        return None
    return f"{last[1]}:{last[2]}", max((r[0] for r in lines if r[0] <= address and r[3]), default=0)


def explain(text, programs):
    m = re.match(r"(.*?\[([^\]]+)\] crashed )(at |outside of the program at )(0x[0-9a-f]+)(.*)", text)
    if not m or m[2] not in programs:
        return text
    lines = programs[m[2]]

    def name(address):
        found = find(lines, int(address, 16))
        return found[0] if found else address

    here = find(lines, int(m[4], 16)) if m[3] == "at " else None

    def callers(c):
        o = []
        for i, a in enumerate(c[1].split(", ")):
            found = find(lines, int(a, 16))
            # the first one may only be where this function made its last call
            if found and (found[0].startswith("start.c:") or (not i and here and found[1] == here[1])):
                continue
            o.append(name(a))
        return ", called from " + ", ".join(o) if o else ""

    rest = re.sub(r", called from (0x[0-9a-f]+(?:, 0x[0-9a-f]+)*)", callers, m[5])
    # the called function matters only if the program had already left it when the crash was noticed
    late = not here or here[0].startswith("start.c:")
    rest = re.sub(r"(, in the call of )(0x[0-9a-f]+)", lambda c: c[1] + name(c[2]) if late else "", rest)
    return m[1] + m[3] + (here[0] if here else m[4]) + rest


def main():
    if len(sys.argv) < 2 or not Path(sys.argv[1]).exists():
        sys.exit(__doc__)
    place = Path(sys.argv[1])
    programs = {}
    for f in [place] if place.is_file() else place.rglob("*.json"):
        try:
            i = json.loads(f.read_text())
        except (OSError, ValueError):
            continue
        if isinstance(i, dict) and "lines" in i:
            if f.stem in programs and programs[f.stem] != i["lines"]:
                sys.exit(f"{place} has several programs named {f.stem}: give the .json file of the right one")
            programs[f.stem] = i["lines"]
    if not programs:
        sys.exit(f"no program in {place}")
    for l in sys.argv[2:] or sys.stdin:
        if re.fullmatch(r"0x[0-9a-f]+", l):
            if len(programs) > 1:
                sys.exit(f"which one of {', '.join(sorted(programs))}? Give its .json file")
            found = find(*programs.values(), int(l, 16))
            print(found[0] if found else l)
            continue
        print(explain(l.rstrip("\r\n"), programs), flush=True)


if __name__ == "__main__":
    main()
