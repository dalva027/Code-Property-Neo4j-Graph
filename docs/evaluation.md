# Evaluation

Phase 5 of [the build plan](build-plan.md) (§6, Phase 5; §7 for the RustXec benchmark). This document
answers the four research questions with the numbers the scripts in `eval/` produce; every table
below is generated (the file it comes from is named under it) and can be reproduced from pinned
inputs ([Reproduction](#11-reproduction)).

## Summary

- **RQ1, effectiveness.**
  - Synthetic corpus: codegraph scores precision and recall 1.00 on all 29 rules with expected
    findings. This is the regression harness the rules were written against.
  - RustXec: on the 40 of 102 cases where a rule applies by the frozen rubric, a finding of an
    expected rule lands on the vulnerable function in **29 (72 %)**, and in **20 of 27 (74 %)**
    without the anchor cases. Coverage over all 102 is 29. A machine review that no person has
    confirmed narrowed or corrected the ground truth of 13 of these cases; without it the result
    is still 29, and 28 to 30 at the extremes (§9).
  - Fix-awareness: in 9 of the 31 class-detected cases the finding disappears in the fixed version.
    The pattern rules mostly keep flagging an unsafe operation after the fix added a check in front
    of it.
  - Supplements:
    - U: 24 of 30 cases detected, U4 5 of 5.
    - D: D2 triage is exact on 12 downstream-crate pairs.
    - T: precision on three real web services is low, with 1 true finding of 24. The causes are
      named in §5.5.
- **RQ2, comparison.**
  - On the same snapshots clippy matches 10 of 40 cases, Semgrep's Rust rules none, and CodeQL none
    of the four it could analyze.
  - On the synthetic corpus the other tools recall 2 to 4 of 36 labelled findings, at precision
    0.50 to 0.75.
  - cargo-audit: D1 equals it on every lockfile compared, and D2 marks 52 % of its alerts on RustXec
    lockfiles as reached only through another dependency.
- **RQ3, scalability.**
  - Graph work costs a median 0.6 s per kLOC and grows sublinearly; a 110 kLOC crate takes about two
    minutes end to end, most of it rust-analyzer.
  - Depth bounds: the reachability bound is generous, but the taint bound of 16 hops misses 10 to
    20 % of flows.
  - networkx answers identically and faster per query once loaded, but loading costs as much as the
    queries.
- **RQ4, the visualization.** Two case studies reach the answering line in three clicks each, from
  views that a findings list does not have. No user study was run.


## 1. Research questions

| | Question | Answered by |
|---|---|---|
| RQ1 | Effectiveness: does codegraph find vulnerabilities, and how precisely? | Precision and recall per rule on the synthetic corpus; detection, fix-awareness, triage rank and noise on RustXec; the U, D and T supplements |
| RQ2 | Comparison: how does it compare with the tools a Rust developer already has? | clippy, Semgrep and CodeQL on the same RustXec snapshots and the synthetic corpus, normalized to SARIF; cargo-audit for D1/D2; cargo-geiger for unsafe counts |
| RQ3 | Scalability: what does the graph cost, and is a graph database the right store? | Times and graph sizes over every RustXec snapshot; depth-bound sensitivity; the same reachability queries in networkx |
| RQ4 | Usefulness of the visualization | Two written case studies (no participants were recruited) |

## 2. Setup

| Item | Version or value |
|---|---|
| codegraph | API 0.4.0, rule catalogue 0.3.0 (digest `23401e51…`), extractor `codegraph-extract` 0.2.0 (rust-analyzer crates 0.0.358) |
| Rust toolchain (extractor, clippy, geiger) | 1.99.1 (`rust:1-slim-bookworm`); CodeQL's extractor pins 1.99.0 |
| Advisory database | RustSec advisory-db `965bf9ad` (2026-11-03), offline |
| RustXec | index `83a893b`; snapshots rebuilt from git (`eval/rustxec/README.md`) |
| Compared tools | clippy 0.1.99; cargo-geiger 0.14.0; cargo-audit 0.22.2; Semgrep 1.187.0 with semgrep-rules `a5ad1714` (`rust/lang/security`, 10 rules); CodeQL 2.27.6 (`codeql/rust-queries`, suite `rust-security-extended`) |
| Machine | Apple silicon, 8 cores, 8 GB; Docker VM of 3.8 GB holding Neo4j 5 (about 1 GB) and every Rust-side container, capped at 2 GB (extractor; 1.8 GB after Neo4j was once killed for memory) or 2 GB (clippy, geiger, CodeQL) |
| Isolation | Nothing from an analyzed project ran during codegraph's analysis. clippy, cargo-geiger and CodeQL compile or load build scripts; they ran in a container with `--network none`, after a separate `cargo fetch` that only downloaded sources |

## 3. Data sets

| Set | Cases | What it measures | Where |
|---|---|---|---|
| Synthetic corpus | 5 samples, 62 expected findings | Precision and recall per rule (§7.8, condition 2); the other tools' precision per class | `repos/vuln-samples/*/expected.json` |
| RustXec | 102 RustSec cases in 89 projects; 2 excluded; 40 in scope, 13 of them anchor cases | Detection, fix-awareness, triage rank and noise on real vulnerabilities; coverage | `eval/rustxec/cases.yaml` (frozen 2026-11-11) |
| U supplement | 83 cases (77 unsound advisories, 3 Rudra, 3 both); 4 excluded; 30 in scope | Class U on the advisories RustXec excludes by construction (§7.3) | `eval/supplement/cases.yaml` (frozen 2026-11-25) |
| D benchmark | 12 advisories, 2 downstream crates each | D2's function-level triage against cargo-audit (§7.5) | `eval/dbench.py` |
| T services | 3 open-source web services | Precision of the taint rules on real application code | `eval/tservices/` |

`expected_rules` of both RustXec sets were decided from the advisory text and the fix diff before
any analyzer ran on the snapshots, and frozen; neither file has an amendment. The 15 anchor cases of
§7.6 (13 of them in scope) were run during phases 2 and 3 and rules were adjusted on them, so every
RustXec table is also given without them.

## 4. Protocol and metrics

Every snapshot is scanned as its affected workspace member only, with the extractor; library crates
get library-mode sources (the parameters of their public functions). All 35 rules run. The output
of every tool is the same SARIF shape, normalized by `eval/sarif_norm.py` into a finding with a
rule, a file, a line and a class (U, P, T, C); rules that only report that unsafe or FFI code
exists (codegraph U1, U2, U5; clippy's `undocumented_unsafe_blocks`; Semgrep's `unsafe-usage`) are
kept apart as surface findings and never count as detecting anything.

- **Lands on the ground truth**: the finding's first line is inside a ground-truth function's span
  in the vulnerable snapshot (file-granularity cases: anywhere in the file). Ground truth outside
  the scanned member cannot be hit and counts as a miss.
- **Rule match** (codegraph): a finding of one of the case's frozen `expected_rules` lands on the
  ground truth. **Class match** (every tool): a defect finding of an expected rule's class does.
  **One hop**: a finding of that class sits in a direct caller or callee of a ground-truth
  function; reported beside detection, never added to it.
- **Fix-awareness**: the detecting findings, keyed by rule, file and enclosing function, are gone
  from the fixed snapshot (*removed*) or not (*still present*).
- **Triage rank**: the expected rank of the first true finding among the tool's findings of the
  expected classes in that crate, ordered by severity then confidence (codegraph) or SARIF level
  (others), ties broken at random; MRR counts a miss as 0.
- **Noise**: defect findings per 1000 non-blank lines of Rust on the fixed snapshot, a proxy for
  false positives (RustXec holds positives only).
- **Two denominators** (§7.8): detection, fix-awareness and rank over the in-scope cases; coverage
  over all cases; both appear together.

## 5. RQ1: effectiveness

### 5.1 Synthetic corpus: precision and recall per rule

All 29 rules with expected findings score precision 1.00 and recall 1.00 on the five samples
(62 expected findings, `eval/results/synthetic.md`). This is the regression harness the rules were
written against, so the result shows the rules do what they were specified to do, nothing more. The
comparison with other tools on the same samples is in §6.2.

### 5.2 RustXec

187 of the 200 snapshot runs had the extractor's facts. The other 13 ran on tree-sitter facts
alone: the four wasmtime cases (8 snapshots), whose workspace needs sources from a git submodule
that the fetch step does not check out, and five snapshots where rust-analyzer ran out of its 2 GB
(juniper's fixed snapshot, matrix-sdk-crypto, sqlx). All are out of scope except juniper.

**Coverage (all 102 cases).** 40 cases are in scope, 2 are excluded, and for 60 no rule applies by
the frozen rubric (§10 lists them by kind of gap). In scope per class: U 21 of 46, P 10 of 28, T 8
of 18, C 1 of 10.

**Detection (`eval/results/rustxec/scores.md`).** Over the 40 in-scope cases, and over all 102 in
brackets:

| Class | In scope | Rule match | Class match | One hop only | Removed on fix | Still present |
|---|---|---|---|---|---|---|
| U | 21 | 18 (86 %) [18/46] | 19 (90 %) [19/46] | 1 | 4 | 15 |
| P | 10 | 5 (50 %) [5/28] | 6 (60 %) [6/28] | 2 | 2 | 4 |
| T | 8 | 6 (75 %) [6/18] | 6 (75 %) [6/18] | 0 | 3 | 3 |
| C | 1 | 0 [0/10] | 0 [0/10] | 0 | 0 | 0 |
| **all** | **40** | **29 (72 %) [29/102]** | **31 (78 %) [31/102]** | 3 | 9 | 22 |

Without the 13 anchor cases (the unseen subset of 27): rule match **20 of 27 (74 %)** [20/102],
class match 22 of 27 (81 %); U 14 of 17, P 4 of 8, T 2 of 2. The anchors do not inflate the rate:
the unseen subset scores as well as the whole.

Per expected rule (rule match / cases): `dangerous-unsafe-op` 16/19, `unsafe-length-from-input` 6/7,
`overflow-candidate` 4/6, `unbounded-recursion` 2/5, `panic-reachable-from-entry` 2/2,
`unchecked-index` 2/2, `unsafe-send-sync-impl` 2/2, `path-traversal` 1/2, `header-injection` 1/1,
`open-redirect` 1/1, `weak-hash-algorithm` 0/1, `unbounded-allocation` 0/1, `command-injection` 0/1.

The 11 cases without a rule match, by cause:

| Cause | Cases |
|---|---|
| The vulnerable code is in another workspace member than the one scanned (the protocol scans the affected member only) | alloy-json-abi RUSTSEC-2024-0362 (all ground truth outside), gix-fs RUSTSEC-2024-0350, gix-transport RUSTSEC-2024-0335 (the `Command` call is in gix-command) |
| A finding of the right class sits one call away | protobuf RUSTSEC-2024-0437 (P5 reports the `skip_group`/`skip_field` cycle on `skip_field`, which is not in the ground truth), eyre RUSTSEC-2024-0021 (the U3 operation is in the callee `OwnedPtr::into_box`), web-push RUSTSEC-2025-0015 (no P4 finding; only a P1 panic in a neighbouring function) |
| The rule fires in the right function with another rule of the same class | serde-json-wasm RUSTSEC-2024-0012 (P3 instead of P5: the recursion closes through serde's generic `Visitor`, which the call graph does not resolve), transpose RUSTSEC-2023-0080 (P2 instead of P3/U3; the U3 operation is in the callee `transpose_small`) |
| The rule reports per file, not per function | gix-features RUSTSEC-2025-0021: C1 is reported once for the file that imports `sha1` (line 1), so it never lands inside the ground-truth functions; the Phase 2 anchor check matched per file and counted it |
| Not reported | prost-types RUSTSEC-2021-0073 (`+=` on an i64 field that the taint rules do not treat as input), byte_struct RUSTSEC-2021-0032 (`mem::uninitialized` is not among the U3 operations the rubric credited; file-level case) |

**Fix-awareness.** Of the 31 class-detected cases, the detecting findings are gone from the fixed
snapshot in 9 and still present in 22. This is the weak point of pattern rules: where a fix adds a
bounds or length check in front of the same `ptr::copy`, `set_len` or `get_unchecked` (smallvec's
`insert_many` is the textbook case), the unsafe operation, and so the U3 finding, stays (15 of the
19 detected U cases). The nine that disappear are cases where the fix changed the flagged line or
function itself, so that no finding with the same rule, file and function remains: grcov,
linked-list-allocator, stackvector, scratchpad and rust-av (U3), zlib-rs (P5), hpack (P1), tar (T3)
and hyper (P3).

**Triage rank.** Among the codegraph findings of the expected classes in each crate (median 19 per
crate, up to 380), the first true finding has a median expected rank of 4.9 where it is found; it
is first in 4 cases, in the top 5 in 15 and in the top 10 in 17. MRR over all 40 cases (misses count
0) is 0.24. Severity and confidence are coarse ranking keys: many findings of one rule share both,
so ties dominate the rank.

**Noise.** On the fixed snapshots codegraph reports a median of 8.9 defect findings per kLOC, almost
all of them class P (6.2 per kLOC: `unchecked-index` and `panic-reachable-from-entry` on library
APIs, where every public function is an entry point), against 0.6 for U and 0.1 for T. This is the
false-positive proxy RustXec allows; precision itself comes from §5.1 and §5.5.

**Exploratory, not detection.** Some defect finding of any class lands on the blamed code in 58 of
the 100 non-excluded cases, including 23 where the rubric expected nothing. Those are mostly
`panic-reachable-from-entry`, `overflow-candidate` and `unchecked-index` on parsers and decoders:
they point a reviewer at the right function, but they are not about the vulnerability and are not
counted anywhere else.

### 5.3 U supplement: unsound advisories and Rudra's bugs

RustXec leaves out the `unsound` advisories by construction, which are the cases unsafe-focused
rules fit best (§7.3). The supplement (`eval/supplement/`, 83 cases, frozen before any run) takes
every RustSec `unsound` advisory and every Rudra-reported advisory that links a fix commit or pull
request; 4 are excluded and 30 are in scope. 154 of 158 snapshot runs had the extractor's facts (one
crate needs a nightly-only Cargo feature, one ran out of memory).

| | In scope | Rule match | One hop only | Removed on fix | Still present |
|---|---|---|---|---|---|
| U supplement | 30 | **24 (80 %)** [24/83] | 3 | 9 | 15 |
| per distinct fix | 28 | 23 (82 %) | | | |

Per expected rule: `dangerous-unsafe-op` 17/23, `unsafe-send-sync-impl` 5/5,
`unsafe-length-from-input` 4/4, `overflow-candidate` 1/1. U4 detects all five Send/Sync cases,
including the three Rudra Send/Sync-variance bugs (lock_api, parc, v9), but none of them disappears
in the fixed snapshot: the fixes add a `T: Send` or `T: Sync` bound and keep the `unsafe impl`, and
U4 flags every `unsafe impl Send/Sync` regardless of bounds. Checking for an unbounded type
parameter would turn U4 into a fix-aware rule. Of the six U3 misses, three have a U3 finding one
call away; the other three are not reported: a raw-pointer `.read()` method call (tracing,
RUSTSEC-2023-0078), which the rubric counts as `ptr::read` but the catalogue matches only in its
path form, and two operations whose miss was not investigated further (RUSTSEC-2021-0005,
RUSTSEC-2026-0134). Noise on the fixed snapshots: median 6.7 defect findings per kLOC (U 3.1).

### 5.4 D benchmark: downstream crates

For each RustXec advisory that names affected functions (16), `eval/dbench.py` generated a crate that
calls one affected function from `main` and a crate that only depends on the vulnerable version
(the newest non-yanked release in the affected range, every feature enabled; nothing compiled). For
4 advisories every vulnerable release is yanked (zerocopy, dashmap, rusqlite, yottadb), so 12
pairs were built (`eval/results/dbench.md`):

| | Result |
|---|---|
| cargo-audit flags both crates | 12 of 12 |
| codegraph marks the calling crate `vulnerable-api-reachable` | **12 of 12** |
| codegraph marks the depending crate `vulnerable-dependency-unused` | **12 of 12** |
| codegraph's `vulnerable-dependency` advisories equal cargo-audit's | 24 of 24 crates |

The cases include methods (`lru::LruCache::iter`), trait methods
(`fltk::prelude::WidgetExt::set_label_type`), items behind a feature (`tokio::sync`) and paths that
changed between versions (lettre's `smtp` module), all resolved by rust-analyzer to the path the
advisory names. On the three real crates of Phase 1 (ripgrep 11.0.2, fd 7.4.0, zola 0.9.0) D1 and D3
still equal cargo-audit exactly with the current rules (3+6, 3+8 and 40+46 advisories).

### 5.5 T supplement: taint findings on real web services

Three open-source services were scanned at pinned commits and every finding of a taint rule was
labelled by reading its evidence path against the source (`eval/results/tservices.md`; labels and
reasons in `eval/tservices/labels.yaml`):

| Service | Framework | kLOC | Taint findings | True | False |
|---|---|---|---|---|---|
| miniserve | actix-web | 7.6 | 6 | 1 | 5 |
| rustypaste | actix-web | 4.6 | 18 | 0 | 18 |
| realworld-axum-sqlx | axum, sqlx | 1.9 | 0 | 0 | 0 |

Precision of the taint rules on real application code is **1 of 24**. The false positives have four
causes, each a known approximation of the analysis:

- **Context-insensitive return values (11).** rustypaste's `safe_path_join` rejects any path outside
  the upload directory and puts the offending name only into its error. The return-value summary of
  the function joins all its callers, so the request parameter of one handler appears to reach the
  file operations of every other caller. A call-site-sensitive summary, or a sanitizer entry for
  functions that validate path containment, removes all eleven.
- **Operator input taken as attacker input (7).** `std::env::var` is a source, which is right for a
  CLI argument but not for a variable the operator sets to point at a configuration file; three of
  these are in `build.rs`, which runs at build time.
- **Library-mode sources in a binary (2).** rustypaste has a `lib.rs`, so the parameters of its public
  functions are sources, though only the server calls them, with configuration values.
- **Arithmetic that cannot overflow (3).** u64 running totals and a subtraction whose operand is
  always positive.

The true positive is in miniserve's upload handler: the value of the multipart `mkdir` field is
pushed onto the upload directory with `PathBuf::push`, which replaces the base when the value is an
absolute path, and neither the `..` check nor `sanitize_path` (used only as a yes/no check) rejects
a root component. It was found by reading the evidence path and has not been confirmed by running
miniserve; it should be verified and, if real, reported privately to the maintainers before this
document is published. realworld-axum-sqlx builds every query with sqlx's compile-checked macros,
which T2 deliberately does not flag; its 0 is the correct answer.

The labels are a machine labelling by Claude, recorded as such; a person has not confirmed them.
They rest on a few distinct judgments, each of which can be checked without running anything:

- the eleven context-insensitivity labels all depend on `safe_path_join` rejecting a path outside
  its base, which rustypaste's own unit test `test_safe_join_path` (`src/util.rs`, line 494) asserts
  for `..`, `../` and absolute paths;
- the seven operator-input labels depend on the threat model: an environment variable, or a
  variable cargo sets while building, is set by whoever runs the program, not by a remote client;
- the other five (two library-mode sources, three arithmetic sites) are individual readings of the
  code.

Whether or not the miniserve finding holds up, precision is 0 or 1 of 24.

## 6. RQ2: comparison with existing tools

### 6.1 The same RustXec snapshots

Every tool's findings were scored with the same class-level protocol (§4; `eval/results/rustxec/scores.md`).
clippy builds the crate, and 31 of the 40 in-scope vulnerable snapshots built offline with today's
dependency resolution (the rest need native libraries the build image lacks, such as nettle or
yottadb, or no longer resolve). Semgrep ran on all of them.

| Tool | Snapshots analyzed | Class match, in scope | On the 31 cases clippy built | Unique cases | Noise (defect findings / kLOC, fixed) |
|---|---|---|---|---|---|
| codegraph | 40/40 | **31/40 (78 %)** | 23/31 | 22 | 8.9 |
| clippy (defaults + 11 restriction lints) | 31/40 | 10/40 (25 %) | 10/31 | 1 (prost-types RUSTSEC-2021-0073, `arithmetic_side_effects`) | 13.6 |
| Semgrep (10 Rust rules) | 40/40 | 0/40 | | 0 | 0.0 |
| CodeQL (security-extended; in-scope T and C cases only) | 4 of the 9 attempted | 0/4 | | 0 | 0.0 |

CodeQL was attempted on the nine in-scope T and C cases. It completed on the four that are single
crates (tar, hyper-staticfile, hyper, rust-av) and ran out of its 2 GB on the five that are members
of larger workspaces (three gitoxide crates, trillium, actix-http), because its extractor loads the
whole workspace. On the four it found none of the vulnerabilities; its only results are three
`rust/log-injection` findings in hyper's test server. Its default threat model starts flows at
remote input; the parameters of a library's public functions, where these cases' input enters, are
not sources for it.

All tools together reach 32 of 40 (unseen subset: 23 of 27). clippy's class matches are lenient in
its favour: an `indexing_slicing` or `arithmetic_side_effects` lint anywhere in a recursive parser
counts as a P match for an unbounded-recursion case, though the lint says nothing about recursion.
Most of clippy's ten matches are such `arithmetic_side_effects` or `indexing_slicing` lints; two name a
mechanism close to the vulnerability (`non_send_fields_in_send_ty` on metrics-util, `uninit_vec` on
reorder). On the 9 cases both tools matched, codegraph's finding is of an expected rule in 8. Semgrep's Rust rules cover insecure hashes, TLS settings and
the use of `unsafe` (a surface rule); none of them is the mechanism of an in-scope case. On the
blamed functions of all 100 cases (exploratory, any class), some codegraph defect finding lands in
58, clippy in 41, Semgrep in 1.

### 6.2 The synthetic corpus: precision per tool

On the samples, scored per class within the same function as an expected finding
(`eval/results/synthetic.md`; the crypto sample does not compile against today's dependencies, so
clippy has no result there):

| Tool | Expected findings recalled | Findings | True positives | False positives | Precision |
|---|---|---|---|---|---|
| codegraph | 36 of 36 | 36 | 36 | 0 | 1.00 (by construction, §5.1) |
| clippy | 4 of 36 | 8 | 6 | 2 | 0.75 |
| Semgrep | 2 of 36 | 2 | 1 | 1 | 0.50 |
| CodeQL (security-extended) | 2 of 36 | 4 | 2 | 2 | 0.50 |

On the taint sample CodeQL reports one of its path-traversal flows (`rust/path-injection` in the
axum service) and none of the command, SQL, SSRF, redirect or header flows; it adds nine crypto
findings there (hard-coded keys, weak hashing of sensitive data, cleartext logging), which fall
outside the classes that sample labels. On the crypto sample its `rust/disabled-certificate-check`
matches the expected TLS finding, and its two `rust/hard-coded-cryptographic-value` findings sit in
`main`, where the sample labels nothing.

### 6.3 cargo-audit (D1 and D2)

D1 equals cargo-audit 0.22.2 on every lockfile compared: the three Phase 1 crates (46 vulnerability
and 60 informational advisories) and the 24 D-benchmark crates. What codegraph adds is the triage
(`eval/results/rq2.md`). Over the five RustXec snapshots whose lockfile names a vulnerable version
(44 cargo-audit alerts): 1 is `vulnerable-api-reachable` (2 %), 20 are crates the code calls
directly (45 %), and **23 (52 %) are crates reached only through another dependency**, which D2
reports at low confidence; none is unused. On the D benchmark the split is exact (§5.4). So the
reachability split halves the alerts a reviewer must act on first; that is the "substantial cut" the
plan expected, smaller than hoped because the advisory database names affected functions for few
advisories, so most alerts can only be triaged per crate.

### 6.4 clippy's sites and the reachability filter

P1 and P2 report once per function with every site in the evidence, so the comparison with clippy
is per site (`eval/results/rq2.md`). On the 81 vulnerable snapshots clippy checked, 32 to 45 % of its
sites per lint group cannot be attributed to a function at all (clippy reports a site inside a
`macro_rules!` body at the macro's definition). Of the attributable sites, the reachability filter
drops only 1.4 to 3.3 %. This is not the filter failing: 79 of the 81 crates are libraries, and in a
library every public function is an entry point, so almost everything is reachable. The filter's
effect belongs to applications, where `main` and the request handlers are the only roots; RustXec
holds two binary-only crates with three clippy sites between them, so it cannot show that effect.
Building application crates with clippy was outside the build permission of this evaluation.

### 6.5 cargo-geiger

On the vulnerable snapshots of the 26 U cases geiger could build (31 packages), unsafe trait counts
agree for all 31 packages, unsafe impls for 29 and unsafe functions for 20 (`eval/results/rq2.md`).
Where they differ, codegraph mostly counts more: it reads the whole source tree, including
cfg-disabled bindings and targets the build skipped (libsqlite3-sys 1,413 against 0, pyo3-ffi 1,187
against 250). The one case where geiger counts more is pyo3 (366 against 145), whose macros generate
unsafe functions that a syntactic count does not see.

## 7. RQ3: scalability

### 7.1 Cost per crate

From the RustXec run, one crate per size step (vulnerable snapshots, chosen by size before any
timing was looked at; `eval/results/scale/table.md`, figure `eval/results/figures/scale-time.svg`):

| Crate | kLOC | Nodes | Edges | FLOWS_TO | Extract (s) | Store (s) | Reach (s) | 35 rules (s) | Total (s) |
|---|---|---|---|---|---|---|---|---|---|
| lru (RUSTSEC-2021-0130) | 1.4 | 1,322 | 3,440 | 592 | 5.0 | 0.4 | 0.0 | 0.2 | 5.8 |
| smallvec (RUSTSEC-2021-0003) | 3.1 | 4,116 | 11,628 | 3,107 | 18.7 | 3.2 | 0.1 | 3.9 | 29.7 |
| tar (RUSTSEC-2021-0080) | 5.3 | 9,433 | 27,885 | 7,464 | 6.5 | 3.0 | 0.1 | 2.2 | 12.2 |
| grcov (RUSTSEC-2025-0005) | 11.7 | 10,162 | 29,796 | 8,689 | 14.7 | 2.3 | 0.1 | 2.3 | 20.7 |
| quinn-proto (RUSTSEC-2024-0373) | 22.9 | 19,286 | 55,995 | 13,191 | 13.6 | 3.6 | 0.1 | 2.8 | 21.0 |
| openssl (RUSTSEC-2024-0357) | 31.0 | 21,573 | 59,831 | 11,412 | 7.5 | 3.8 | 0.0 | 3.8 | 18.1 |
| rustls (RUSTSEC-2024-0336) | 42.6 | 18,481 | 57,871 | 12,894 | 12.0 | 3.8 | 0.1 | 3.5 | 20.4 |
| tokio (RUSTSEC-2021-0072) | 60.7 | 36,321 | 103,517 | 24,850 | 34.6 | 7.4 | 0.1 | 3.9 | 47.9 |
| regex (RUSTSEC-2022-0013) | 70.5 | 36,160 | 94,649 | 25,485 | 28.2 | 6.4 | 0.1 | 5.5 | 41.8 |
| sequoia-openpgp (RUSTSEC-2024-0345) | 109.6 | 86,571 | 290,822 | 86,702 | 63.8 | 20.2 | 0.2 | 24.9 | 113.8 |

Over all 200 snapshots (3.45 MLOC): median 17.9 s per snapshot end to end, maximum 453 s (juniper,
whose rust-analyzer run took 441 s just under the memory cap). The graph side (store, reachability
and all 35 rules) costs a median of 0.59 s per kLOC and grows sublinearly with the size of the graph
(log-log slope 0.60 against the edge count over the 175 extractor runs above 1,000 edges, r = 0.78);
extraction is dominated by rust-analyzer loading the dependencies, not by the size of
the scanned member. No single rule took more than 5.4 s on any snapshot; the slowest are the taint
rules on pyo3 (85 kLOC) and `unchecked-index` on large crates (figure `rule-latency.svg`). The two
snapshots of containers.rs (RUSTSEC-2021-0010, 2 kLOC) ran while a CodeQL trial competed for the
same CPUs; their times are not representative.

### 7.2 Sensitivity to the depth bounds

Four crates were scanned once and the two path bounds varied (`eval/results/scale/depth.md`, figure
`depth.svg`). tokio ran on tree-sitter facts in this experiment (the extractor ran out of the
lowered 1.8 GB cap), so it has no flow numbers.

- **Entry reachability** (`MAX_ENTRY_DEPTH`, default 10). tar, openssl and tokio reach every
  reachable function within 3 to 4 calls of an entry point; hyper keeps growing to 16 and the default
  covers 817 of its 848 (96 %), with P1 at 72 of 77 findings. The bound costs nothing measurable (the
  pass takes 0.02 to 0.12 s at any bound), so it could be raised to 16 without a price.
- **Taint propagation** (`flow.MAX_HOPS`, default 16). Findings keep growing past the default: hyper
  has 17 at 16 hops and 21 at 24, openssl 36 and 39, tar saturates at 16. The default therefore
  misses about 10 to 20 % of the flows a longer bound finds; at 24 hops the taint rules still take
  under 2 s per crate (3.5 s for hyper at 32), so 24 is the better default.

### 7.3 Neo4j against an in-memory graph

The same queries run on networkx over the edges exported from the database
(`eval/results/scale/depth.md`): entry reachability over CALLS and REFERENCES, and a plain data-flow
closure over FLOWS_TO, PASSES and RETURNS_TO from every node without an incoming edge, level by
level as the taint rules do.

| Crate | Call graph nodes / edges | Reach: Cypher | Reach: networkx | Flow graph nodes / edges | Closure: Cypher | Closure: networkx | Export and load |
|---|---|---|---|---|---|---|---|
| tar | 323 / 970 | 35 ms | 0.6 ms | 8,298 / 10,106 | 635 ms | 3 ms | 0.59 s |
| hyper | 1,237 / 2,377 | 105 ms | 0.7 ms | 16,345 / 19,756 | 416 ms | 5 ms | 0.52 s |
| openssl | 1,876 / 3,463 | 103 ms | 1.4 ms | 14,509 / 18,271 | 372 ms | 5 ms | 0.53 s |

Both give identical answers on every crate. Once the edges are in memory, networkx is 60 to 200
times faster per query, but exporting and loading them (0.5 to 0.6 s) costs about as much as the two
Cypher queries together. The case for the graph database is therefore not raw traversal speed at this size:
it is that one store holds every project, the findings and their evidence, serves the UI's
neighbourhood, path and blast-radius queries directly, and lets a rule be written as a query rather
than as code over an ad hoc structure. At the sizes measured (up to 290,000 edges) an in-memory graph
would be fast enough too; the database becomes necessary when the graph no longer fits in the
analysis process, or is shared between analyses and the UI, as here.

## 8. RQ4: usefulness of the visualization

No participants were recruited, so the plan's fallback applies: two written case studies, each a
task from the plan done in the UI on a real snapshot, with the number of clicks to the answer and
what the UI showed at each step. Both projects were scanned through the API as a user would; the
API used its own advisory database, which is newer than the pinned one. Screenshots are in
`docs/figures/`.

### Case A: does a cargo-audit alert matter? (grcov 0.8.19)

cargo-audit reports, among others, RUSTSEC-2025-0168 for zip 2.2.0: "incorrect path
canonicalization during archive extraction leading to arbitrary file write". grcov reads coverage
archives, so the alert sounds serious, and a search of grcov's source for `extract` finds a method of
that name in `src/producer.rs`.

1. Select the project, open **Dependencies** (2 clicks): the dependency graph shows the advisories
   with paths from grcov to them (`case-a-1-advisories.png`).
2. Select the advisory (click 3): the panel names the affected functions,
   `zip::read::ZipArchive::extract` and `zip::unstable::stream::ZipStreamReader::extract`, the
   dependency path `grcov → zip`, and every call grcov makes into zip, grouped by caller with file
   and line: `ZipArchive::new`, `len`, `by_index`, `by_name`, `ZipFile::name`, `size`. None is
   marked as an affected function (`case-a-2-blast-radius.png`).
3. Open one call line (click 4): grcov's own `Archive::extract` looks an entry up with `by_name`
   and writes it to a path its caller chose (`case-a-3-source.png`).

Answer after three clicks: grcov uses zip but not the extraction routine the advisory is about,
so the alert does not apply to its current code; upgrading is still the cheap fix. The text search
would have pointed at the wrong `extract`. D2 makes the same call in the findings list
(`vulnerable-crate-used`, "none of the 2 affected functions is called directly"). What the view
cannot say: whether a future change would call `extract`, and whether some other dependency of
grcov calls it (function-level triage follows grcov's own calls only).

### Case B: trace a path traversal (tar 0.4.35)

RUSTSEC-2021-0080: unpacking an archive can create directories outside the destination.

1. Select the project (click 1): the findings list groups 13 `path-traversal` findings, all at
   low confidence (they come from library parameters).
2. Select the finding in `EntryFields::unpack_in` (click 2): the evidence path has 9 steps, from
   the `dst` parameter of the public `Entry::unpack_in` through `file_dst`, `parent()` and `p` to
   `std::fs::create_dir_all`; the graph highlights the two functions involved
   (`case-b-1-path-start.png`).
3. Select the last step (click 3): the source panel opens at `src/entry.rs:417`,
   `fs::create_dir_all(&parent)`, with the path's earlier steps numbered in the gutter, and
   `self.validate_inside_dst(&dst, parent)` five lines below it (`case-b-2-path-sink.png`).

Directories are created before the check that they lie inside the destination; that ordering is
the vulnerability, and the fix moves the creation after the check (the finding is gone in the fixed
snapshot). Two limits showed. The path starts at the destination parameter, not at the archive
entry's name: the entry's components are pushed onto `file_dst` a few lines above line 411, which
the source panel shows but the path does not mark as a step. And all 13 path-traversal findings in the crate
share one severity and confidence, so nothing ranks this one above the others: its expected position
in the list is 7th.

### What the case studies show

Both questions took three clicks from the project list to the line that answers them, and in both
the answer came from a view that a flat list of findings cannot give: the calls into one crate
next to the advisory's affected functions, and the ordered path ending in source with the next
check in view. Neither case measures how long a person needs to read those views, or whether they
draw the right conclusion; the task-based study with developers (time to answer, questionnaire)
remains future work.

## 9. Threats to validity

- **Ground truth from fix diffs, reviewed by a machine.** 74 of RustXec's ground truths (and all 83
  of the supplement's) come from the fix diff, which can include incidental changes; 13 RustXec
  cases were narrowed by hand. The review of §7.4 step 2 (22 sampled cases plus 4 flagged ones in
  RustXec, 35 in the supplement) is a machine review by Claude and is labelled so in both
  `cases.yaml` files; a person has not confirmed it. The detection results do not hinge on it
  (`eval/robustness.py`, `eval/results/robustness.md`):
  - With the automatic ground truth in place of every reviewed one, RustXec's rule match stays at
    29 of 40 and the supplement's goes from 24 to 25 of 30.
  - The reviews decide three cases. arrow (RUSTSEC-2021-0118) is a hit only because the review
    replaced a diff that misses the vulnerable functions. gix-fs (RUSTSEC-2024-0350) and
    RUSTSEC-2026-0134 are misses only because the review narrowed the ground truth. Taking the less
    and the more favourable outcome per case bounds the results at 28 to 30 of 40 and 24 to 25 of 30.
  - On the in-scope cases no review touched, codegraph matches 20 of 27 in RustXec (74 %) and 14 of
    18 in the supplement (78 %).
  - Against the functions the advisories themselves name (a human-written reference, available for
    12 in-scope cases in each set) it matches 6 of 12 in RustXec, 9 under the curated ground truth
    on the same cases, and 8 of 12 in the supplement, the same as curated. Of the five RustXec cases
    where the two disagree, four miss against the advisory's list because it names a public entry
    point (`inflate`, `Archive::unpack`) or a trait declaration, while the finding sits in the
    internal function or the implementation that holds the defect; one (eyre, RUSTSEC-2024-0021)
    is the reverse.
- **The in-scope subsets were decided by the same party that built the rules**, from the advisory
  text and the diff, against a written rubric, before any scoring run. The rubric favours
  literal readings of the rule definitions, which keeps the subsets small (40 of 102, 30 of 83).
- **Anchor cases** informed rule changes after the freeze; the tables without them are the unseen
  measure.
- **The synthetic corpus was written with the rules** and is their regression harness; codegraph's
  precision and recall of 1 there is consistency, not an independent measurement. The other tools
  never saw it, which makes it a fair, if small and codegraph-shaped, comparison set for them.
- **Snapshots resolved today.** clippy, geiger and CodeQL need a lockfile; where a snapshot had
  none, `cargo fetch` resolved its dependencies against today's index, so builds can differ from
  what the project compiled at the time, and some fail.
- **Tool configuration.** clippy ran with its defaults plus the restriction lints that map to rules;
  Semgrep with its ten Rust rules; CodeQL with its security-extended suite. Other configurations
  would give other numbers. The class mapping of each tool's rules is explicit in
  `eval/sarif_norm.py`.
- **Small per-class counts** (RustXec C: 1 in scope; U4: 2 in RustXec, 5 in the supplement). Per-class
  results are descriptive.
- **Shared machine.** Timings come from one 8 GB laptop with Neo4j in a 3.8 GB VM; absolute numbers
  are machine-specific, the scaling trends are the result. All timings use a monotonic clock that
  stops while the machine sleeps. The RustXec run shared the host with the Semgrep runs for part of
  its length, and two small snapshots overlapped a CodeQL trial (§7.1).
- **The D benchmark is constructed.** Its crates call one affected function by its full path from
  `main`; real code reaches affected functions through re-exports, traits and generics, which the
  benchmark exercises only in part (§5.4).
- **Scoped comparisons.** CodeQL ran on a subset (§10.3), and clippy only where a snapshot still
  builds; the per-tool tables say how many snapshots each tool analyzed.

## 10. Limitations

### 10.1 What no rule covers

60 of RustXec's 102 cases have no applicable rule by the frozen rubric. Grouped by the kind of gap
(each case under the first group its frozen reason matches; the full list with every reason is in
`eval/results/rustxec/scores.md`):

| Gap | Cases | U | P | T | C |
|---|---|---|---|---|---|
| Logic: protocol, state, sanitizer, validation, compiler | 18 | 6 | 3 | 8 | 1 |
| Lifetime, variance or aliasing unsoundness (no syntactic pattern) | 11 | 10 | 0 | 1 | 0 |
| Non-termination or exhaustion without a listed allocation sink | 10 | 0 | 10 | 0 | 0 |
| Cryptographic logic (nonce, signature, entropy, digest, constraint) | 7 | 0 | 0 | 0 | 7 |
| Panic or arithmetic form outside P1-P3 (`assert!`, literal index, `as` cast) | 6 | 1 | 4 | 1 | 0 |
| Unsafe operation outside the U3 list (raw deref, offset, `CStr`, FFI call) | 6 | 5 | 1 | 0 | 0 |
| Concurrency: races, thread affinity | 2 | 2 | 0 | 0 | 0 |

The first four groups are beyond what pattern and reachability rules can see; the last three are
near misses that a larger catalogue would cover (`assert!` as a P1 sink, raw-pointer dereference
and `offset` under U3, a P4 sink for `hyper::body::to_bytes`), each at the price of more findings.

### 10.2 Limits of the analysis, as the evaluation showed them

- **One workspace member at a time.** In three in-scope misses the vulnerable code, or the end of the
  flow, is in a sibling member (gix-transport's `Command` call in gix-command, gix-fs's file
  operations in gix-worktree, alloy-json-abi's recursion in its parser crate).
- **Context-insensitive interprocedural flow.** A function's return value joins all its callers;
  this caused 11 of the 23 false taint findings on the web services.
- **Sources.** `std::env::var` and library parameters are sources everywhere; on applications this
  over-approximates (7 and 2 false findings), and in `build.rs` it is wrong.
- **Rules that do not follow fixes.** U4 ignores the bounds on an `unsafe impl Send/Sync`, so all five
  of its supplement detections persist after the fix; U3 flags the operation, not the missing check,
  so 15 of 19 detected U cases persist.
- **Granularity.** C1 reports per file and so never lands on a function; P5 misses recursion that
  closes through a generic trait callback (serde's `Visitor`); method-call forms of raw-pointer
  reads (`p.read()`) are not matched as `ptr::read`.
- **Bounds.** The taint bound of 16 hops misses 10 to 20 % of the flows 24 hops find (§7.2).

### 10.3 Limits of the setup

- rust-analyzer needs more memory than the 1.8 to 2 GB the machine could give it beside Neo4j for a
  few large workspaces (juniper, matrix-sdk-crypto, sqlx, one supplement crate); those snapshots, and
  the wasmtime cases whose workspace needs git-submodule sources and one crate needing a nightly-only
  Cargo feature, ran on tree-sitter facts (13 of 200 RustXec runs, 4 of 158 supplement runs).
- clippy, geiger and CodeQL depend on a build: 38 of 200 snapshots failed for clippy and 18 of 45 for
  geiger (native libraries absent from the build image, resolution against today's index). CodeQL
  took two to five minutes per small crate and was run on the synthetic corpus and the in-scope T and
  C cases only, of which it completed the four single-crate ones (the multi-crate workspaces exceeded
  2 GB).
- The reachability filter could only be measured on libraries (§6.4).
- Two reviews remain machine work that no person has confirmed: the ground-truth reviews in both
  `cases.yaml` files and the labels of the T supplement. §9 bounds their effect on detection (28 to
  30 of 40, 24 to 25 of 30), and §5.5 names the few judgments the T labels rest on.
  `eval/review_checklist.py` sets out every item with its evidence for a later human pass.



## 11. Reproduction

`eval/README.md` ("Phase 5: reproducing the evaluation") lists the one-time setup and the commands
in order; each step is resumable. The raw outputs (SARIF per tool and snapshot, graph dumps, run
records) are written under the gitignored `eval/corpus/runs/`; the tables and figures this document
quotes are in `eval/results/`. `eval/robustness.py` regenerates the robustness table of §9 from
the same runs.
