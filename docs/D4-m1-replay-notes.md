<!-- Working notes from the d4 branch (Khoa). Their numbers are merged into docs/D4.md sections 5 and 6; this file is kept for traceability. The recorder it names is now scripts/record_demo_m1.sh and its video is docs/demo.mp4. -->

# D4 — Final report: zero-length `memcpy` in libheif (Track B)

## 1. Links

- Repository: https://github.com/lordzadd/libheif-fuzz-d2/tree/d4 (branch `d4`)
- Final commit (D4 work): `10ed8cf56310d133eb611e9dbd63c12c5612eef5`
  (a later documentation-only commit writes this hash into the source Markdown)
- Demo video (85 s, no login required):

  https://raw.githubusercontent.com/lordzadd/libheif-fuzz-d2/d4/docs/demo.mp4

- Recorded with `bash scripts/record_demo.sh docs/demo.mp4`; the commands it shows are in `scripts/demo_run.sh`.

## 2. Target and threat model

The target is libheif 1.23.4, vendored at commit `08075aebcc0d9bf7d35f900c36114b1b6e90ed7d`.
libheif parses ISOBMFF/HEIF files; the seven upstream fuzz targets are `api_fuzzer`,
`box_fuzzer`, `color_conversion_fuzzer`, `encoder_fuzzer`, `file_fuzzer`, `sequence_fuzzer`
and `tile_fuzzer`. The in-scope entry point is untrusted bytes reaching
`heif_context_read_from_memory` and the ISOBMFF box parser (plus the direct box parser and
the API surface exercised by `api_fuzzer`).

Threat model: an attacker controls the bytes of a HEIF file or memory buffer handed to a
decoder service. We detect failures with Clang libFuzzer + AddressSanitizer +
UndefinedBehaviorSanitizer (`-fno-sanitize-recover`), i.e. a sanitizer finding aborts the
process. External codecs (HEVC, AV1, JPEG, JPEG2000) are disabled in `scripts/build.sh`;
the built-in uncompressed codec is enabled. Therefore this work covers parsing and API
paths available in that configuration, not external codec internals. All inputs are
synthetic: the 133 upstream fixtures in `libheif/fuzzing/data/corpus`, small generated
byte patterns, and libFuzzer mutations. `CANARY.txt` in each result directory records a
synthetic-data canary; no real user data is used.

The D3 baseline found **219 unique crashing inputs** from two root-cause classes, both
"empty container `data()` passed to `memcpy` with length 0" (UBSan `nonnull` violation).

## 3. Method

- **Builds.** `scripts/build.sh` (CMake, Clang/libFuzzer, ASan+UBSan). `build/` = unpatched
  source; `build-fixed/` = patched source; `build-release/` = libFuzzer only, no ASan/UBSan;
  `build-d4-base/` = unpatched source rebuilt with the *same* compiler as `build-fixed`
  (see §5).
- **Sustained campaign.** `harness/campaign.py`: 5 rounds × 30 s per target, `-fork=2
  -ignore_crashes=1`, 3 targets concurrently (6 nominal cores). It writes per-round logs,
  the growing corpora, de-duplicated crash artifacts, `campaign.csv`, and a 427-sample
  coverage-over-time table. CPU time comes from `getrusage(RUSAGE_CHILDREN)`; coverage is
  libFuzzer's `cov:` edge count from its own status lines. D4 runs the identical campaign
  against the patched build.
- **Crash analysis.** `harness/analyze.py` reproduces every artifact with a symbolized
  stack, groups by root cause, and minimizes one representative per group with
  `-minimize_crash=1`.
- **Replay.** `harness/replay.py` replays every unique crashing input (`-runs=1`) and the
  complete final corpus (`-runs=0 -fork=2 -ignore_crashes=1`) against a chosen build.
  Success for a replay row is exit 0 with no sanitizer diagnostic; the corpus metric is the
  number of new crash artifacts.
- **D4 targeted attack.** `harness/d4_targeted.py` generates 62 synthetic, zero-length-biased
  byte patterns (empty boxes for 29 four-character codes, zero-payload `av1C`/`hvcC`,
  HEVC start-code runs, and the D3 8-byte reproducer). Each pattern is replayed against
  both builds in every target (868 runs), then the patched build is fuzzed for 30 s per
  target starting from that biased seed corpus.
- **Code-reading attack.** `harness/d4_inventory.py` records 21 remaining `memcpy` sites
  whose pointer comes from a container, with the guard status and why each is or is not
  reachable. `harness/tables.py` regenerates the tables below from the raw CSV/JSON files.

## 4. Results

### Baseline (D3, unpatched)

| metric | value |
|---|---|
| campaign wall / CPU | 491.21 s / 1284.98 s = **0.3569 CPU-hours** |
| rounds / targets | 35 (5 × 7) |
| crash artifact files / unique inputs | 226 / **219** |
| root-cause classes | 2 (C1: 188 inputs, minimized 25 → **8** bytes; C2: 31 inputs, 813 → **308** bytes) |
| edge coverage | 6,445–34,223 per target (427 time samples) |
| replay on `build` | **226/226** replays aborted; 14 corpus crash artifacts |
| replay on `build-release` (no ASan/UBSan) | **0/226** aborted — findings are sanitizer-only, not exploitable |

C1: an empty `av1C` box makes `Box_av1C::parse` call `BitstreamRange::read` with
`m_config_OBUs.data() == nullptr` and length 0, reaching `memcpy` at
`libheif/bitstream.cc:115`. C2 is the same mistake in `heif_item_get_item_data`
(`heif_items.cc:170`). Neither copies any byte; there is no OOB access and ASan reports no
invalid memory access.

### D4 attack on the mitigation

| attempt | setting | outcome |
|---|---|---|
| sustained patched campaign | same 5 × 30 s, 7 targets, 6 cores | **0 unique crashes**, 511.07 s wall / 1142.66 s CPU = **0.3174 CPU-hours** |
| hand-designed probes | 62 patterns × 2 builds × 7 targets = 868 runs | unpatched **14/868** aborted (all `box_fuzzer` empty-box patterns); patched **0/868** |
| guided fuzz from zero-length-biased seeds | 30 s × 7 targets on patched build | **0** unique crash artifacts |
| same-toolchain replay (unpatched, clang 21) | 219 inputs / 226 replays | **226/226** aborted, 10 corpus crash artifacts |
| same replay on patched build | identical inputs and toolchain | **0/226** aborted, 0 corpus crash artifacts |

Final edge coverage on the patched campaign: `api_fuzzer` 7,415; `box_fuzzer` 3,580;
`color_conversion_fuzzer` 1,675; `encoder_fuzzer` 2,014; `file_fuzzer` 7,701;
`sequence_fuzzer` 5,291; `tile_fuzzer` 6,832.

Static inventory (`results/d4/inventory.csv`): 21 candidate `memcpy` sites — 11 patched and
all 11 verified to carry a zero-length guard; 2 already guarded upstream; 2 guarded by their
callers; 3 not reachable from these fuzz targets; 1 decode-path requiring a valid image; 1
encoder write-path; 1 in an external codec not compiled into the build.

## 5. Mitigation

The D3 patch is a source change in six files (52 insertions, 15 deletions): zero-length
guards in `bitstream.cc` (constructor, `StreamReader_memory::read`, `BitstreamRange::read`,
both `StreamWriter::write` overloads), `heif_items.cc`, `heif_color.cc`, `hevc_boxes.cc`,
`vvc_boxes.cc` and `context.cc`. It covers the **class** of zero-length buffer copies whose
pointer can come from an empty container, not just the two observed inputs.

Before/after on identical inputs (same toolchain, clang 21):

| metric | unpatched | patched |
|---|---|---|
| crash replays that aborted | 226 / 226 | **0 / 226** |
| distinct sanitizer signatures | 2 | 0 |
| new crash artifacts from corpus replay | 10 | 0 |

A confound was found during D4: the original `build/` had cached Clang 18.1.3 + `ld.gold`,
while `build-fixed/` used Clang 21 + `lld`, so absolute coverage counts from those two
builds are not comparable. To control for this, D4 rebuilt the unpatched source from commit
`4cb65ae` with the same Clang 21 toolchain (`build-d4-base/`) and repeated the replay; the
table above uses that fair comparison. Crash outcomes (abort vs clean exit) are unchanged
by the compiler choice.

## 6. Attacking your mitigation

We tried to get past the fix; we did not succeed, and below is exactly what we tried.

1. **Same campaign, patched build.** If the guards were incomplete, sustained fuzzing would
   rediscover C1/C2 or find a sibling. It found **0 crashes** in 0.3174 CPU-hours. Failure
   reason: the guard at `BitstreamRange::read` is the common choke point for every box
   parser, and `StreamReader_memory::read` guards the actual `memcpy`, so the zero-length
   read returns before any null pointer reaches `memcpy`.
2. **Designed zero-length boxes.** We generated empty `av1C`, `hvcC`, `mini`, `grid`,
   `ienc`, `tsel`, arbitrary 8-byte zero-payload boxes, and `ftyp`-prefixed variants. These
   reproduce the old abort on the unpatched build (14 box_fuzzer runs) but exit cleanly on
   the patched build (0/868). Failure reason: `size == 0` is caught before the copy.
3. **Biased mutation campaign.** Seeding the patched fuzzer with those patterns and fuzzing
   30 s per target produced no crash artifact. Failure reason: mutations that shrink a read
   to zero bytes hit the guard; mutations that keep a non-zero length have a non-null
   destination.
4. **Code-reading search for sibling sites.** We enumerated 21 `memcpy` calls fed by
   containers. The unpatched ones are unreachable in this configuration for concrete
   reasons: `heif_text.cc:71` is an API the fuzz target never calls; `heif_regions.cc:48`
   and `:751` are called by `api_fuzzer` only when the count/length is already known to be
   positive; `image-items/hevc.cc:178` and `:193` belong to the encoder-only
   `set_preencoded_hevc_image` path; `mask_image.cc:114` needs a valid mask image with
   positive dimensions; `box.cc:2181` is an encoder write path with `write_n > 0`; VVdec
   sites are not compiled because external codecs are disabled. The upstream code itself
   guards the same pattern at `file.cc:1398`.
5. **Different bug classes.** An attacker could look for a *non-zero* length with a null
   pointer, integer overflow in a length computation, or bugs in disabled external codecs.
   Those are outside the D3 mitigation and outside this build's scope; we did not find one
   with the supplied harness, and we do not claim the patch addresses them.

**Which attackers the mitigation stops:** any file-driven input that makes a parser or API
read/copy zero bytes through the patched stream/container APIs in this build, including an
attacker who has read the code and deliberately targets empty boxes or zero-length items.
**Which it does not stop:** callers that bypass those APIs (unreachable here), other
sanitizer classes, and code paths in builds with external codecs enabled. A stronger fix
would replace ad-hoc guards with a single audited `safe_copy()` helper used at every
`memcpy`, add a CI lint rule banning `memcpy` with `.data()` and a runtime length, patch all
21 inventoried sites, and re-fuzz with all codecs enabled plus directed API tests for the
region and text-item functions.

## 7. Lessons

- Pin the compiler and linker explicitly in `scripts/build.sh` from the start; a stale CMake
  cache silently changed Clang 18 → 21 and made coverage numbers incomparable until we
  rebuilt a same-toolchain baseline.
- A class-level fix is best expressed as one shared helper rather than eleven local guards;
  a lint rule would have found the remaining sites before fuzzing did.
- Empty-container `data()` is a recurring pattern; directed probes are cheap (868 runs) and
  gave a precise before/after signal that the long campaign alone could not.
- With another month we would enable external codecs, add directed API tests for text and
  region items, run a much longer campaign with multiple sanitizer configurations, and
  measure line coverage with a single fixed toolchain so before/after coverage is directly
  comparable.
- Keep canary/provenance files and per-attempt raw CSVs with every result so every claim in
  this report can be regenerated with `harness/tables.py`.
