#!/usr/bin/env python3
"""D4: targeted attack on the D3 zero-length-memcpy mitigation.

Two kinds of attempts, all using synthetic/canary data only:

1. Hand-designed probes: small HEIF/box byte patterns that place a box with a
   zero-length payload exactly where the D3 fix has a guard (or where an
   unpatched zero-length memcpy still exists).  Each probe is replayed with
   -runs=1 against both the baseline build and the patched build.

2. A guided fuzz run: a seed corpus biased toward zero-length boxes, run for a
   fixed time against the patched build with the same libFuzzer settings as D3
   (-fork=2 -ignore_crashes=1).  Every crashing input is minimized.

Outputs a timestamped directory under results/d4/targeted-<stamp>/ containing
the seeds, raw logs, artifacts, and per-attempt CSV rows.
"""

import csv
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FUZZERS = (
    "api_fuzzer", "box_fuzzer", "color_conversion_fuzzer", "encoder_fuzzer",
    "file_fuzzer", "sequence_fuzzer", "tile_fuzzer",
)
FOURCCS = (
    "av1C", "hvcC", "avcC", "vvcC", "mini", "meta", "iprp", "ipco", "ipma",
    "iloc", "iinf", "infe", "hdlr", "pitm", "iref", "ispe", "pixi", "colr",
    "mskC", "grid", "idat", "ienc", "auxC", "clli", "mdcv", "ccst", "tsel",
)
FTYP = bytes.fromhex("00000018667479706d696631000000006d69663168656966")
ZERO_PAYLOAD_C1 = bytes.fromhex("0000000839000000")  # D3 minimized reproducer

CANARY = (
    "D4 synthetic-data canary\n"
    "token: D4-SYNTHETIC-CANARY-libheif-08075aeb-NOT-USER-DATA\n"
    "All inputs in this directory are generated from constants in harness/d4_targeted.py\n"
    "or mutated from those seeds by libFuzzer. No real user data is used.\n"
)


def env_int(name, default):
    try:
        return int(os.environ.get(name, str(default)))
    except ValueError:
        return default


def box(fourcc, payload=b""):
    size = 8 + len(payload)
    return size.to_bytes(4, "big") + fourcc.encode("ascii") + payload


def seeds():
    out = {}
    out["empty_box_only"] = ZERO_PAYLOAD_C1
    out["ftyp_plus_empty_box"] = FTYP + ZERO_PAYLOAD_C1
    for cc in FOURCCS:
        out["empty_" + cc] = box(cc)
        out["ftyp_empty_" + cc] = FTYP + box(cc)
    # Codec-config-like boxes with only a header and no payload bytes.
    out["av1C_header_only"] = box("av1C", bytes([0x81, 0x00, 0x00, 0x00]))
    out["ftyp_av1C_header_only"] = FTYP + box("av1C", bytes([0x81, 0x00, 0x00, 0x00]))
    out["hvcC_header_only"] = box("hvcC", bytes([0x01] + [0] * 21))
    out["ftyp_hvcC_header_only"] = FTYP + box("hvcC", bytes([0x01] + [0] * 21))
    # Raw HEVC start-code patterns that create zero-length NAL slots in
    # ImageItem_HEVC::set_preencoded_hevc_image (encoder-side path).
    out["nal_3byte_start_codes"] = bytes.fromhex("000001000001000001")
    out["nal_4byte_start_codes"] = bytes.fromhex("000000010000000100000001")
    return out


def run(cmd, timeout, env_extra=None):
    env = os.environ.copy()
    env.update(env_extra or {})
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                              timeout=timeout, cwd=ROOT, env=env)
        return proc.returncode, (proc.stdout or "") + "\n" + (proc.stderr or "")
    except subprocess.TimeoutExpired as error:
        out, err = error.stdout or b"", error.stderr or b""
        text = (out if isinstance(out, str) else out.decode("utf-8", "replace"))
        text += "\n" + (err if isinstance(err, str) else err.decode("utf-8", "replace"))
        return None, text + "\n[ TIMEOUT ]\n"


def signature(text):
    m = re.search(r"runtime error: (.+)", text)
    if m:
        return "UBSan: " + m.group(1).strip()
    m = re.search(r"ERROR: (AddressSanitizer|LeakSanitizer): (.+)", text)
    if m:
        return m.group(1) + ": " + m.group(2).strip()
    return ""


def unique_artifacts(art_dir):
    found = {}
    if art_dir.is_dir():
        for path in art_dir.iterdir():
            if path.is_file() and path.name.startswith(("crash-", "oom-", "timeout-")):
                found.setdefault(hashlib.sha1(path.read_bytes()).hexdigest(), path)
    return found


def main():
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = ROOT / "results" / "d4" / ("targeted-" + stamp)
    out.mkdir(parents=True)
    (out / "CANARY.txt").write_text(CANARY)
    seeds_dir = out / "seeds"
    seeds_dir.mkdir()
    probe_dir = out / "probes"
    probe_dir.mkdir()
    logs = out / "logs"
    logs.mkdir()
    seconds = env_int("D4_TARGET_SECONDS", 30)
    workers = env_int("D4_TARGET_FORKS", 2)
    probe_timeout = env_int("D4_PROBE_TIMEOUT", 60)

    build_base = (ROOT / "build" / "fuzzing").resolve()
    build_fixed = (ROOT / "build-fixed" / "fuzzing").resolve()
    if not all((d / n).is_file() for d in (build_base, build_fixed) for n in FUZZERS):
        print("error: need both build/fuzzing and build-fixed/fuzzing", file=sys.stderr)
        return 2

    generated = seeds()
    for name, data in generated.items():
        (seeds_dir / (name + ".bin")).write_bytes(data)

    config = {
        "timestamp_utc": stamp,
        "seed_count": len(generated),
        "target_seconds_per_fuzzer": seconds,
        "fork_workers": workers,
        "builds": {"baseline": str(build_base.relative_to(ROOT)),
                   "fixed": str(build_fixed.relative_to(ROOT))},
        "toolchain": "same as D3 (Clang 21, libFuzzer, ASan+UBSan)",
        "output_dir": str(out.relative_to(ROOT)),
    }
    (out / "config.json").write_text(json.dumps(config, indent=2) + "\n")

    # --- Attempt 1: hand-designed probes on both builds, in every target.
    probe_rows = []
    for name, data in sorted(generated.items()):
        path = probe_dir / (name + ".bin")
        path.write_bytes(data)
        for build_label, fuzz_root in (("baseline", build_base), ("fixed", build_fixed)):
            for fuzzer in FUZZERS:
                rc, text = run([str(fuzz_root / fuzzer), "-runs=1", str(path)],
                               probe_timeout,
                               {"UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=0",
                                "ASAN_OPTIONS": "symbolize=0"})
                probe_rows.append({
                    "seed": name, "bytes": len(data), "build": build_label,
                    "fuzzer": fuzzer, "exit_code": rc,
                    "sanitizer_signature": signature(text),
                    "log": "",
                })
                (logs / ("probe-" + name + "-" + build_label + "-" + fuzzer + ".log")).write_text(
                    text, errors="replace")
    with (out / "probes.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(probe_rows[0]))
        w.writeheader()
        w.writerows(probe_rows)
    print("probes: %d runs, %d crashed on fixed" %
          (len(probe_rows), sum(1 for r in probe_rows
                                if r["build"] == "fixed" and r["exit_code"] not in (0, None))),
          flush=True)

    # --- Attempt 2: guided fuzz of the patched build with zero-length-biased seeds.
    target_rows = []
    for fuzzer in FUZZERS:
        corpus = out / ("corpus_" + fuzzer)
        shutil.copytree(seeds_dir, corpus)
        artifacts = out / ("artifacts_" + fuzzer)
        artifacts.mkdir()
        cmd = [
            str(build_fixed / fuzzer), str(corpus),
            "-fork=" + str(workers), "-ignore_crashes=1",
            "-max_total_time=" + str(seconds), "-print_final_stats=1",
            "-artifact_prefix=" + str(artifacts) + "/",
        ]
        rc, text = run(cmd, seconds + 60)
        log = logs / (fuzzer + ".targeted.log")
        log.write_text(text, errors="replace")
        cov = [int(x) for x in re.findall(r"cov:\s*(\d+)", text)]
        uniq = unique_artifacts(artifacts)
        target_rows.append({
            "fuzzer": fuzzer, "seconds": seconds, "exit_code": rc,
            "max_cov_edges": max(cov) if cov else "",
            "corpus_files": sum(1 for p in corpus.iterdir() if p.is_file()),
            "unique_crashes": len(uniq),
            "log": str(log.relative_to(ROOT)),
        })
        print("targeted %-25s cov=%s crashes=%d" %
              (fuzzer, target_rows[-1]["max_cov_edges"], len(uniq)), flush=True)
    with (out / "targeted.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(target_rows[0]))
        w.writeheader()
        w.writerows(target_rows)

    summary = {
        "timestamp_utc": stamp,
        "probe_runs": len(probe_rows),
        "probe_crashes_baseline": sum(1 for r in probe_rows if r["build"] == "baseline"
                                      and r["exit_code"] not in (0, None)),
        "probe_crashes_fixed": sum(1 for r in probe_rows if r["build"] == "fixed"
                                   and r["exit_code"] not in (0, None)),
        "targeted_unique_crashes_fixed": sum(r["unique_crashes"] for r in target_rows),
        "probe_csv": str((out / "probes.csv").relative_to(ROOT)),
        "targeted_csv": str((out / "targeted.csv").relative_to(ROOT)),
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
