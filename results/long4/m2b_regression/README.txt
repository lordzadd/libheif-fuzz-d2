Regression check for M2b (D4). Inputs: every unit of Campaign B's
sequence_fuzzer final corpus (35 577) and Campaign C's (15 548), 51 125 files.
harness/d3/tools/seq_check.cc opens each file and decodes the first frame of
every sequence track, built against build/ (d3-final, M1+M2) and build-m3/
(d3-final + M3 + M4 + M2b).
  seq_outcomes_*.tsv   name, read ok/err, tracks, frames decoded
  changed_outcomes.tsv the 34 files whose outcome differs, with the error on
                       build-m3 (from heif_check built before M2b was added,
                       i.e. M3/M4 only). All 34 are refused by M3's clap check
                       (26 windows wholly outside the image, 8 clap with an
                       image over 2^31 px); none had a track or a frame before.
Files with at least one decoded frame: 187 on both builds.
Corpus replay (replay.py, results/replay/m2b-regression-*): exit 0 on both,
coverage 7746 -> 7769 (B) and 8349 -> 8380 (C).
