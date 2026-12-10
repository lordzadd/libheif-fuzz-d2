#!/usr/bin/env bash
# Record the D4 demo to docs/demo.mp4 (<= 3 minutes).
# Requires: xterm, gstreamer plugins ximagesrc/x264enc/mp4mux (check with
# gst-inspect-1.0), and an X display (DISPLAY, default :1).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-$ROOT/docs/demo.mp4}"
SECONDS_RECORD="${D4_DEMO_SECONDS:-170}"
DISPLAY_NUM="${DISPLAY:-:1}"

for tool in xterm gst-launch-1.0; do
  command -v "$tool" >/dev/null 2>&1 || { echo "missing: $tool" >&2; exit 1; }
done
for plugin in ximagesrc x264enc mp4mux videoconvert; do
  gst-inspect-1.0 "$plugin" >/dev/null 2>&1 || { echo "missing gstreamer plugin: $plugin" >&2; exit 1; }
done

export DISPLAY="$DISPLAY_NUM"
cd "$ROOT"

# Run the demo in a large terminal so its output is legible in the recording.
xterm -title "D4 demo" -geometry 170x42+0+0 -fa "DejaVu Sans Mono" -fs 11 \
  -e bash -c 'bash scripts/demo_run.sh; echo; echo "[demo finished - window stays open]"; exec bash' &
XT_PID=$!

sleep 3

# Record the screen.  -e sends EOS so the MP4 is finalized when time runs out.
timeout -s INT "${SECONDS_RECORD}s" gst-launch-1.0 -e \
  ximagesrc use-damage=false ! \
  videoconvert ! \
  video/x-raw,framerate=12/1 ! \
  x264enc tune=zerolatency speed-preset=ultrafast bitrate=1800 ! \
  mp4mux ! \
  filesink location="$OUT" || true

kill "$XT_PID" 2>/dev/null || true
wait "$XT_PID" 2>/dev/null || true

echo "Wrote $OUT"
ls -lh "$OUT"
command -v gst-discoverer-1.0 >/dev/null 2>&1 && gst-discoverer-1.0 "$OUT" | grep -E 'Duration|video' | head -5 || true
