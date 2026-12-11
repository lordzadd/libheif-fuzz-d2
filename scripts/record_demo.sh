#!/usr/bin/env bash
# Driver for the D4 demo video (no audio). Every command runs live; the
# "typing" only prints each command before running it. Captions are '#' lines.
# One screen per step, so each result stays readable.
#
#   script -q -t 2> timing.txt -c 'bash scripts/record_demo.sh' session.raw
#
# Needs: build-release-pinned, build-release-d3final, build-ubsan-pinned,
# build-ubsan-d3final (scripts/build_d4.sh), build/ (d3-final ASan) and
# build-m3/ (this checkout, M1-M4 + M2b).
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=print_stacktrace=0
stty cols 112 rows 32 2>/dev/null

B=$'\033[1m'; C=$'\033[38;5;214m'; G=$'\033[38;5;245m'; R=$'\033[0m'
title() { clear; printf '%s%s%s\n' "$B" "$*" "$R"; sleep 1.2; }
caption() { printf '%s# %s%s\n' "$C" "$*" "$R"; sleep 1.4; }
type_run() {  # prompt, type the command, run it, hold for $2 seconds
  printf '%s$ %s' "$G" "$R"
  local s="$1" i
  for ((i = 0; i < ${#s}; i++)); do printf '%s' "${s:i:1}"; sleep 0.015; done
  printf '\n'; sleep 0.4
  eval "$1"
  sleep "${2:-3}"
}
rss() {  # one release-build measurement, as in scripts/demo.sh
  python3 harness/d3/measure_rss.py --target "$1" --input "$2" 2>/dev/null | tail -n 1 \
    | awk -F, '{printf "   exit %s   %6.2f s   %7.1f MB peak RSS\n", $3, $4, $5}'
}

title "libheif fuzzing - D4 demo (team not Claude)"
printf '%sEverything runs live on our x86_64 runner, from the committed repository. No audio.%s\n\n' "$G" "$R"
type_run "git log --oneline -3" 4

title "1. D3 attack R1: a 45-byte HEIF file, release build (no sanitizer)"
caption "pinned libheif (no mitigation)"
type_run "rss build-release-pinned/fuzzing/box_fuzzer results/baseline/repro_snuc_oom_min.bin" 1
caption "d3-final (our mitigation M2)"
type_run "rss build-release-d3final/fuzzing/box_fuzzer results/baseline/repro_snuc_oom_min.bin" 5

title "2. Attacking M2: a 35-byte 'stsc' box from our fuzzing, release build WITH M2"
caption "as found by the fuzzer"
type_run "rss build-release-d3final/fuzzing/box_fuzzer results/long4/m2_seqtables/stsc_min.bin" 1
caption "same box, entry count set to the security limit"
type_run "rss build-release-d3final/fuzzing/box_fuzzer results/long4/m2_seqtables/stsc_limit_handedited.bin" 3
caption "stronger fix M2b: same input, any allocation > 64 MB is flagged. d3-final, then with M2b:"
type_run "build/fuzzing/box_fuzzer results/long4/m2_seqtables/stsc_limit_handedited.bin -runs=1 -malloc_limit_mb=64 2>&1 | grep -m1 -oE 'out-of-memory \(malloc\([0-9]+\)\)'" 0.5
type_run "build-m3/fuzzing/box_fuzzer results/long4/m2_seqtables/stsc_limit_handedited.bin -runs=1 -malloc_limit_mb=64 2>&1 | grep -m1 -oE 'Executed.*'" 6

title "2b. All 703 artifacts of attack campaign long4c, d3-final vs M2b (classify_oom.py)"
type_run "cut -d, -f1,6 results/long4c/oom_classes.csv | sed 1d | sort | uniq -c | sort -k2,2 -k1,1nr" 8

title "3. D3 finding C1: an 8-byte box under UBSan"
caption "pinned, then d3-final (our mitigation M1)"
type_run "build-ubsan-pinned/fuzzing/box_fuzzer results/d3/baseline-20261120T173225Z/analysis/inputs/49608d53a10a2a91fb7f226b588123ac3c36470e/minimized.bin -runs=1 2>&1 | grep -m1 -oE 'runtime error: [^,]*'" 0.5
type_run "build-ubsan-d3final/fuzzing/box_fuzzer results/d3/baseline-20261120T173225Z/analysis/inputs/49608d53a10a2a91fb7f226b588123ac3c36470e/minimized.bin -runs=1 2>&1 | grep -m1 -oE 'Executed.*'" 5

title "4. Attacking M1: an ordinary 817-byte image, region-ID list call, UBSan build WITH M1"
type_run "build-ubsan-d3final/fuzzing/api_lists_fuzzer results/long4/m1_api_lists/input_no_regions.heif -runs=1 2>&1 | grep -m1 'runtime error' | sed 's|^.*/libheif/libheif/||'" 3
caption "over the 81 committed seed images: inputs that hit it, unpatched vs M1"
type_run "for b in d3-baseline d3-final; do echo \"\$b: \$(awk -F, 'NR>1 && \$3!=\"\"' results/long4/m1_api_lists/api_lists_\$b.csv | wc -l) of 81\"; done" 6

title "5. The numbers, regenerated from raw results (tables_d3.py)"
type_run "python3 harness/d3/tables_d3.py | sed -n '/^## Campaign E/,/^## Sweeps/p;/^## R1 re-measured/,/^## Independent/p' | grep -v '^\$' | grep -v -e '^## Sweeps' -e '^## Independent'" 10

clear
printf '%sDone.%s  Report: docs/D4.md   Raw results: results/   Reproduce: README.md\n' "$B" "$R"
printf '%sgithub.com/lordzadd/libheif-fuzz-d2 (branch d3-review)%s\n' "$G" "$R"
sleep 4
