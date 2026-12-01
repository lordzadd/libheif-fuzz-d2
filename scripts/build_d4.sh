#!/usr/bin/env bash
# Build every libheif variant the D4 report measures, from the git tags, so each
# number traces to an exact commit. Run once after scripts/cloud_setup.sh.
#
#   bash scripts/build_d4.sh            # all variants (~1 h on 4 cores)
#   bash scripts/build_d4.sh asan       # only the ASan builds
#
# Source trees (git worktrees under .worktrees/):
#   pinned   = tag d3-baseline  (libheif 08075aeb, no mitigation)
#   d3final  = tag d3-final     (pinned + M1 + M2: the submitted D3 mitigation)
#   this checkout's libheif/    (d3-final + M3 + M4, later work) -> build-m3/
#
# Build directories (all git-ignored):
#   build-asan-pinned/  build-asan-d3final/   -fsanitize=fuzzer,address
#   build-ubsan-pinned/ build-ubsan-d3final/  Campaign A sanitizer set:
#       -fsanitize=fuzzer,address,undefined,shift,integer, abort on report,
#       except 'enum' (recoverable: see U1 in the report)
#   build-release-pinned/ build-release-d3final/  -fsanitize=fuzzer -O2, no sanitizer
#   build-m3/                                     ASan, this checkout
# Each gets the extra D3/D4 harnesses from harness/d3/fuzzers/ as well.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
WHICH="${1:-all}"
export CC="${CC:-clang-18}" CXX="${CXX:-clang++-18}"

worktree() {  # $1 tag, $2 dir
  if [ ! -d "$2" ]; then
    git worktree add --detach "$2" "$1" >/dev/null
  fi
}

extras() {  # $1 build dir, $2 source tree, $3 compile flags
  mkdir -p "$1/libheif/libheif" "$1/fuzzing"
  cp "$1/libheif/heif_version.h" "$1/libheif/libheif/"
  for src in harness/d3/fuzzers/*.cc; do
    "$CXX" -std=c++20 $3 -g -O1 -I"$2/libheif/libheif/api" -I"$1/libheif" "$src" \
      "$1/libheif/libheif.a" $(pkg-config --libs libde265 aom zlib libbrotlidec libbrotlienc) \
      -lx265 -lpthread -o "$1/fuzzing/$(basename "$src" .cc)"
  done
}

ASAN='-fsanitize=fuzzer,address -g -fno-omit-frame-pointer'
UBSAN='-fsanitize=fuzzer,address,undefined,shift,integer -fno-sanitize-recover=undefined,shift,integer -fsanitize-recover=enum -g -fno-omit-frame-pointer'
REL='-fsanitize=fuzzer -O2 -g'

worktree d3-baseline .worktrees/pinned
worktree d3-final .worktrees/d3final

for tree in pinned d3final; do
  src="$ROOT/.worktrees/$tree"
  for kind in asan ubsan release; do
    [ "$WHICH" = all ] || [ "$WHICH" = "$kind" ] || continue
    case $kind in asan) F=$ASAN;; ubsan) F=$UBSAN;; release) F=$REL;; esac
    out="$ROOT/build-$kind-$tree"
    echo "== $out"
    (cd "$src" && BUILD_DIR="$out" FUZZING_COMPILE_OPTIONS="$F" bash scripts/build_d3.sh > "$out.log" 2>&1)
    extras "$out" "$src" "$F"
  done
done

if [ "$WHICH" = all ] || [ "$WHICH" = asan ]; then
  echo "== $ROOT/build-m3"
  BUILD_DIR="$ROOT/build-m3" FUZZING_COMPILE_OPTIONS="$ASAN" bash scripts/build_d3.sh > "$ROOT/build-m3.log" 2>&1
  extras "$ROOT/build-m3" "$ROOT" "$ASAN"
fi
echo "done"
