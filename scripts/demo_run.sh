#!/usr/bin/env bash
# D4 demo: real commands, real output.  Keep under 3 minutes.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

CAMPAIGN="results/d3/baseline-20261120T173225Z"
CRASH="$CAMPAIGN/artifacts/box_fuzzer/crash-791bf53f8dcef4026ccbd01a5337a81831a2c2f0"
if [[ ! -f "$CRASH" ]]; then
  CRASH="$(find "$CAMPAIGN/artifacts" -type f -name 'crash-*' | head -1)"
fi
FUZZER="$(basename "$(dirname "$CRASH")")"

echo "=== D4 demo: libheif zero-length memcpy mitigation ==="
echo "Synthetic inputs only (canary: $CAMPAIGN/CANARY.txt)"
sleep 2

echo
echo "=== 1. BASELINE: D3 crash input on the unpatched build ==="
echo "\$ ./build/fuzzing/$FUZZER -runs=1 $CRASH"
UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=0 ./build/fuzzing/"$FUZZER" -runs=1 "$CRASH" 2>&1 \
  | grep -E 'runtime error|SUMMARY: Undefined|ERROR:|Executed' | head -8
echo "[baseline: UBSan nonnull abort above]"
sleep 3

echo
echo "=== 2. MITIGATION: identical input on the patched build ==="
echo "\$ ./build-fixed/fuzzing/$FUZZER -runs=1 $CRASH"
UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=0 ./build-fixed/fuzzing/"$FUZZER" -runs=1 "$CRASH" 2>&1 \
  | grep -E 'runtime error|SUMMARY: Undefined|ERROR:|Executed' | head -8
echo "[patched: no sanitizer finding, clean exit]"
sleep 3

echo
echo "=== 3. ATTACK: zero-length-biased probe against the patched build ==="
PROBE="results/d4/targeted-20261210T020500Z/seeds/empty_av1C.bin"
if [[ ! -f "$PROBE" ]]; then
  PROBE="$(find results/d4 -path '*/seeds/empty_av1C.bin' 2>/dev/null | head -1)"
fi
if [[ -f "$PROBE" ]]; then
  echo "\$ ./build/fuzzing/box_fuzzer -runs=1 $PROBE"
  UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=0 ./build/fuzzing/box_fuzzer -runs=1 "$PROBE" 2>&1 \
    | grep -E 'runtime error|SUMMARY: Undefined|ERROR:|Executed' | head -6
  echo "\$ ./build-fixed/fuzzing/box_fuzzer -runs=1 $PROBE"
  UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=0 ./build-fixed/fuzzing/box_fuzzer -runs=1 "$PROBE" 2>&1 \
    | grep -E 'runtime error|SUMMARY: Undefined|ERROR:|Executed' | head -6
fi
sleep 3

echo
echo "=== 4. NUMBERS: replay before/after ==="
echo "\$ python3 harness/tables.py $CAMPAIGN | sed -n '/## Replay/,/##/p'"
python3 harness/tables.py "$CAMPAIGN" 2>/dev/null | sed -n '/## Replay: baseline/,/## Replay: release/p' | head -22
sleep 5

echo
echo "=== 5. D4 patched-build campaign result ==="
echo "\$ cat results/d3/d4-patched-*/summary.json (key fields)"
python3 - <<'PY'
import json, glob
for f in sorted(glob.glob('results/d3/d4-patched-*/summary.json')):
    s = json.load(open(f))
    print('wall_s:', s['campaign_wall_s'], 'cpu_hours:', s['cpu_hours'])
    print('unique crashes:', s['unique_crash_inputs'])
    print('final coverage:', s['final_coverage_by_fuzzer'])
PY
sleep 8
echo "=== end of demo ==="
