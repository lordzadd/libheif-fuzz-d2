# D4 talk (8 min + 2 min questions) and demo video (max 3 min)

Not part of the graded PDF; a working plan for the team.

## The one idea the talk is built around

**"We claimed class fixes. Reading our own diff broke both of them, and
upstream's independent fix for the same class has the same hole."**

It is our most interesting result, it is easy to show live, and it carries the
528 parts naturally (recurring-vulnerability work, generalization).

## Talk outline (8:00 hard stop)

| time | slide | content |
|---|---|---|
| 0:00-0:45 | 1. Target | libheif decodes iPhone photos for photo services. Threat: one uploaded file. Property: no out-of-bounds memory access. |
| 0:45-1:45 | 2. What fuzzing found | 28 CPU-hours of ASan fuzzing: no memory error. Findings came from targeted techniques. Table: C1/C2 (UB), R1 (45 bytes -> 2 GB, 11.9 s), N1 (heap over-read, known advisory), C3 (handle/decode size mismatch). |
| 1:45-2:30 | 3. Our D3 fixes | M1: guard zero-length copies (UBSan). M2: check payload before sizing arrays (R1 -> 0.07 s, 47 MB). Both described as "class fixes". |
| 2:30-4:00 | 4. Breaking M1 | List all 81 copy sites; 2 unguarded list functions. An ordinary photo: 67/81 seed files abort under UBSan on the patched build. Upstream's own fix (commit 72a2684e) missed the same two sites. **Video excerpt (<= 1 min): demo steps 3-4.** |
| 4:00-5:15 | 5. Breaking M2 | Fuzzing for "big allocation from a tiny file": 35-byte `stsc` box -> 237 MB on the patched build, also on upstream master. M2b (one payload check for every table) blocks it. |
| 5:15-6:00 | 6. Who is stopped | Replayed inputs: stopped. Blind mutation: stopped for patched sites. Someone who read the diff: not stopped. Per-site patches leak their own gaps. |
| 6:00-7:00 | 7. Related work (528) | Klees et al. CCS'18 / Schloegel et al. S&P'24: a null result measures the search. Song et al. S&P'19: ASan missed 4 of 7 findings. FuzzGen (USENIX Sec'20): harness gaps hid N1/C3. MVP (USENIX Sec'20): our bypasses are recurring vulnerabilities inside one codebase. |
| 7:00-7:45 | 8. Generalization (528) | Three oracles that apply to any decoder: header-vs-decoded contract, allocation/input-size ratio, option-enumerating harnesses. How to run them across OSS-Fuzz. |
| 7:45-8:00 | 9. Takeaway | A class fix is a claim: attack it with the sibling list before you call it done. |

Questions to prepare for: "Is C3 a real vulnerability?" (low severity; major
consumers guard it; we report it privately); "Why no new memory bug from
fuzzing?" (OSS-Fuzz has run these exact harnesses for years); "Did you
disclose?" (state the facts honestly, including the early public push).

## Demo video script (record with a terminal, about 2:45)

Prepare: `bash scripts/build_d4.sh` beforehand. Use a large terminal font.
Record with OBS, or `asciinema rec` then convert; upload unlisted and check the
link in a private window.

| time | screen | say |
|---|---|---|
| 0:00-0:15 | `git log --oneline -5`, `ls results/` | "This is our libheif fuzzing repo; every number comes from these raw results." |
| 0:15-0:50 | `bash scripts/demo.sh` step 1 | "R1: a 45-byte file. Unpatched release build: about 2 GB of memory and several seconds (5 s here, 11.9 s in D3's emulated setup). With our fix M2: 0.02 seconds." |
| 0:50-1:25 | step 2 | "Attacking M2: a 35-byte 'stsc' box our fuzzer found costs about 100 MB on the patched build, and 237 MB with its count set to the limit, in a parser M2 never touched." |
| 1:25-1:55 | step 3 | "C1 under UBSan: unpatched aborts, M1 clean." |
| 1:55-2:25 | step 4 | "Attacking M1: an ordinary photo and a normal API call. M1 did not guard this copy; neither did upstream." |
| 2:25-2:45 | step 5 (tables) | "All tables regenerate from raw results with one script." |
