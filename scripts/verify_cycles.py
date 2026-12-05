"""Recompute warm medians and times from the benchmark logs.

Usage: python3 -I verify_cycles.py "<label>=<log path>" ...
Licence: Apache-2.0
Checks each 'sum' line against values recomputed from the 'csv' lines.
"""
import re
import statistics
import sys

OPS_KEM = ["keygen", "encaps", "decaps", "decaps_rej"]
OPS_DSA = ["keygen", "sign", "verify", "verify_bad"]
ALL_OPS = OPS_KEM + [op for op in OPS_DSA if op not in OPS_KEM]


def parse(path):
    mhz = None
    warm = {op: [] for op in ALL_OPS}
    cold = {op: [] for op in ALL_OPS}
    prep = {op: [] for op in ALL_OPS}
    sums = {}
    fails = 0
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            m = re.search(r"counter (\d+) MHz", line)
            if m:
                mhz = int(m.group(1))
            if line.startswith("csv,") and not line.startswith("csv,round"):
                p = line.split(",")
                op, phase, prep_c, op_c, status = p[2], p[4], int(p[6]), int(p[7]), p[8]
                if status != "ok":
                    fails += 1
                    continue
                if op not in warm:
                    warm[op], cold[op], prep[op] = [], [], []
                (warm if phase == "warm" else cold)[op].append(op_c)
                if phase == "warm":
                    prep[op].append(prep_c)
            if line.startswith("sum,"):
                p = line.split(",")
                kv = dict(x.split("=") for x in p[3:])
                sums[p[2]] = {k: int(v) for k, v in kv.items()}
    ops = OPS_DSA if warm.get("sign") else OPS_KEM
    return mhz, warm, cold, prep, sums, fails, ops


def main():
    for arg in sys.argv[1:]:
        label, path = arg.split("=", 1)
        mhz, warm, cold, prep, sums, fails, ops = parse(path)
        print(f"\n=== {label}  ({mhz} MHz, failed runs: {fails})")
        print(f"{'op':11} {'n':>3} {'fw_med':>10} {'recalc_med':>10} {'true_med':>12} "
              f"{'min':>10} {'max':>10} {'ms':>8} {'fw_us':>6} {'match':>5} "
              f"{'cold0':>10} {'prep_med':>9}")
        for op in ops:
            v = sorted(warm[op])
            n = len(v)
            recalc = v[n // 2]            # same rule as firmware (upper median)
            true_med = statistics.median(v)
            ms = recalc / (mhz * 1e3)
            s = sums.get(op, {})
            ok = (s.get("med") == recalc and s.get("min") == v[0]
                  and s.get("max") == v[-1] and s.get("med_us") == int(recalc / mhz))
            pm = statistics.median(prep[op]) if prep[op] else 0
            print(f"{op:11} {n:>3} {s.get('med', 0):>10} {recalc:>10} {true_med:>12.1f} "
                  f"{v[0]:>10} {v[-1]:>10} {ms:>8.3f} {s.get('med_us', 0):>6} "
                  f"{'yes' if ok else 'NO':>5} {cold[op][0]:>10} {pm:>9.0f}")


if __name__ == "__main__":
    main()
