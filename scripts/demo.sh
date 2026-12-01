#!/usr/bin/env bash
# D4 demo, under 3 minutes: attack -> mitigation -> attack on the mitigation.
# Needs the builds from scripts/build_d4.sh. Every input is committed under
# results/; nothing here is generated on the fly.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=print_stacktrace=0
say() { printf '\n\033[1m== %s\033[0m\n' "$*"; sleep 1; }
rss() { python3 harness/d3/measure_rss.py --target "$1" --input "$2" 2>/dev/null | tail -n 1 \
        | awk -F, '{printf "   exit %s   %6.2f s   %7.1f MB peak RSS\n", $3, $4, $5}'; }

say "1. R1 (D3): a 45-byte file, release build of the pinned commit"
rss build-release-pinned/fuzzing/box_fuzzer results/baseline/repro_snuc_oom_min.bin
say "   same file, release build with mitigation M2 (d3-final)"
rss build-release-d3final/fuzzing/box_fuzzer results/baseline/repro_snuc_oom_min.bin

say "2. Attack on M2: 35-byte 'stsc' box, release build WITH M2"
rss build-release-d3final/fuzzing/box_fuzzer results/long4/m2_seqtables/stsc_min.bin
rss build-release-d3final/fuzzing/box_fuzzer results/long4/m2_seqtables/stsc_limit_handedited.bin

say "3. C1 (D3): 8-byte box under UBSan, pinned vs M1"
for b in pinned d3final; do
  printf '   %-8s ' $b
  build-ubsan-$b/fuzzing/box_fuzzer results/d3/baseline-20261120T173225Z/analysis/inputs/49608d53a10a2a91fb7f226b588123ac3c36470e/minimized.bin -runs=1 2>&1 \
    | grep -m1 -oE "runtime error: [^,]*|Executed" | sed 's/Executed/clean/'
done

say "4. Attack on M1: an ordinary image, region-ID list, UBSan build WITH M1"
build-ubsan-d3final/fuzzing/api_lists_fuzzer results/long4/m1_api_lists/input_no_regions.heif -runs=1 2>&1 \
  | grep -m1 "runtime error" | sed 's|^.*/libheif/libheif/||'

say "5. Numbers (python3 harness/d3/tables_d3.py)"
python3 harness/d3/tables_d3.py | sed -n '/Campaign D/,$p' | head -30
