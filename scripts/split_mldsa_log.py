"""Split a raw nRF7002 DK UART capture into per-library / per-level ML-DSA logs.

Usage: python3 -I split_mldsa_log.py <raw_uart.txt> <out_dir> <prefix> <suffix>
  e.g. python3 -I split_mldsa_log.py raw_128.txt logs/nrf7002dk nrf7002dk_v342 128MHz
Writes <out_dir>/<prefix>_<lib>_mldsa<44|65|87>_<suffix>.txt, each holding the
on-device test results for that level followed by its cycle benchmark block
(csv + sum + summary lines), ready for verify_cycles.py.
Licence: Apache-2.0
"""
import os
import re
import sys

LIBS = {"1": "wolfssl", "2": "openssl35", "3": "mldsanative", "4": "oberon"}
SECTION = re.compile(r"^=== \[.* ML-DSA (\d)/\d+\] .* (Tests|Cycle Benchmarks) ===")
XCHECK = re.compile(r"^=== \[.* ML-DSA X-CHECK\]")
BLOCK = re.compile(r"^(\[.* (ML-DSA-\d\d)\] round|--- .* (ML-DSA-\d\d) Cycle Benchmark ---)")
LEVEL = re.compile(r"ML-DSA-(\d\d)\b")


def main():
    raw, out_dir, prefix, suffix = sys.argv[1:5]
    with open(raw, encoding="utf-8", errors="replace") as f:
        lines = [l.rstrip("\r\n") for l in f]

    tests, blocks, xcheck = {}, {}, []
    lib = kind = None
    cur = None
    for line in lines:
        m = SECTION.match(line)
        if m:
            lib, kind, cur = LIBS[m.group(1)], m.group(2), None
            continue
        if XCHECK.match(line):
            lib, kind, cur = "xcheck", "xcheck", None
            xcheck = [line]
            continue
        if line.startswith("===") or line.startswith("====="):
            lib = kind = cur = None
            continue
        if kind == "xcheck":
            xcheck.append(line)
            continue
        if lib is None:
            continue
        if kind == "Tests":
            lm = LEVEL.search(line)
            if lm:
                tests.setdefault((lib, lm.group(1)), []).append(line)
            continue
        if line.startswith("--- Oberon PSA"):
            # Combined PSA API table for all levels: distribute per level.
            cur, psa_hdr = ("psa",), [line]
            continue
        if cur == ("psa",):
            lm = LEVEL.search(line)
            if lm:
                blocks.setdefault((lib, lm.group(1)), []).extend(
                    [""] + psa_hdr + [line])
            elif line.strip():
                psa_hdr.append(line)
            continue
        bm = BLOCK.match(line)
        if bm:
            level = (bm.group(2) or bm.group(3))[-2:]
            cur = (lib, level)
            blocks[cur] = [line]
        elif cur:
            blocks[cur].append(line)

    os.makedirs(out_dir, exist_ok=True)
    for (lib, level), body in sorted(blocks.items()):
        while body and not body[-1].strip():
            body.pop()
        path = os.path.join(out_dir, f"{prefix}_{lib}_mldsa{level}_{suffix}.txt")
        with open(path, "w", encoding="utf-8") as f:
            for t in tests.get((lib, level), []):
                f.write(t + "\n")
            f.write("\n")
            prev = ""
            for b in body:
                if b.strip() or prev.strip():
                    f.write(b + "\n")
                prev = b
        print(path)
    while xcheck and not xcheck[-1].strip():
        xcheck.pop()
    if xcheck:
        path = os.path.join(out_dir, f"{prefix}_mldsa_xcheck.txt")
        with open(path, "w", encoding="utf-8") as f:
            for l in xcheck:
                f.write(l + "\n")
        print(path)


if __name__ == "__main__":
    main()
