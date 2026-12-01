#!/usr/bin/env python3
"""Classify OOM artifacts by the libheif frame that requested the allocation (D4).

For every results/<run>/crashes/<target>/oom-* artifact, replay it with
-malloc_limit_mb=<limit> against each given build and record the requested
allocation size and the first libheif frame of the allocating stack.

  python3 harness/d3/classify_oom.py --run long4c \
      --build d3final=build/fuzzing --build m2b=build-m3/fuzzing

Writes results/<run>/oom_classes.csv (one row per artifact and build) and
prints a count per (build, frame).
"""
import argparse
import collections
import concurrent.futures as cf
import csv
import os
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ENV = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:symbolize=1")
MALLOC = re.compile(r"out-of-memory \(malloc\((\d+)\)\)")
FRAME = re.compile(r"#\d+ 0x[0-9a-f]+ in (.+?) (/\S*/libheif/libheif/(\S+?):(\d+))")


def classify(binary, path, limit):
    p = subprocess.run([binary, str(path), "-runs=1", "-malloc_limit_mb=%d" % limit,
                        "-rss_limit_mb=4096"], capture_output=True, text=True, env=ENV,
                       timeout=120)
    out = p.stdout + p.stderr
    m = MALLOC.search(out)
    if not m:
        return "", "no OOM"
    for fm in FRAME.finditer(out):
        if "include/c++" in fm.group(2):
            continue
        func = re.sub(r"\(.*$", "", fm.group(1))
        return m.group(1), "%s @ %s:%s" % (func, fm.group(3), fm.group(4))
    return m.group(1), "no libheif frame"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", required=True)
    ap.add_argument("--build", action="append", required=True, help="label=fuzzing_dir")
    ap.add_argument("--limit", type=int, default=64)
    ap.add_argument("--jobs", type=int, default=2)
    args = ap.parse_args()
    builds = [b.split("=", 1) for b in args.build]
    arts = sorted((ROOT / "results" / args.run / "crashes").glob("*/oom-*"))
    jobs = [(lab, d, a) for lab, d in builds for a in arts]

    def work(j):
        lab, d, a = j
        size, frame = classify(str(Path(d) / a.parent.name), a, args.limit)
        return {"build": lab, "target": a.parent.name, "artifact": a.name,
                "input_bytes": a.stat().st_size, "malloc_bytes": size, "frame": frame}

    with cf.ThreadPoolExecutor(args.jobs) as ex:
        rows = list(ex.map(work, jobs))
    out = ROOT / "results" / args.run / "oom_classes.csv"
    with open(out, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    c = collections.Counter((r["build"], r["target"], r["frame"]) for r in rows)
    for (b, t, f), n in sorted(c.items()):
        print("%-8s %-12s %5d  %s" % (b, t, n, f))
    print("wrote", out)


if __name__ == "__main__":
    main()
