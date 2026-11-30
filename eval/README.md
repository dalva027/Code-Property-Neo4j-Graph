# Evaluation scripts

Everything here runs against the configured Neo4j (the docker-compose one by default) from the
backend virtualenv, scans into throwaway projects and deletes them afterwards:

```bash
cd backend
export CODEGRAPH_EXTRACTOR=$PWD/../scripts/codegraph-extract-docker ADVISORY_DB_PATH=$PWD/.advisory-db
.venv/bin/python ../eval/<script>.py ...
```

| Script | Phase | What it checks |
|---|---|---|
| `deps_parity.py` | 1 | `vulnerable-dependency` and `unmaintained-or-unsound-dependency` against `cargo audit --json` on real lockfiles, same advisory database |
| `clippy_compare.py` | 2 | P1, P2 and U2 against clippy's `unwrap_used`, `expect_used`, `panic`, `indexing_slicing` and `undocumented_unsafe_blocks`, per source line, plus how many clippy panic sites the reachability filter drops |
| `geiger_compare.py` | 2 | unsafe fn/impl/trait counts per crate against `cargo geiger --output-format Json` |
| `anchors.py` | 2, 3 | the anchor advisories of docs/build-plan.md section 7.6 on their vulnerable snapshots (`--phase 3` for the taint cases, which need the extractor) |
| `receivers.py` | 3 | what the rust-analyzer extractor adds over tree-sitter: the share of called externals whose receiver type is unknown (`?::name`), call sites inside macro invocations, variables and flow edges, per crate and in both modes; no Neo4j needed |
| `rustxec/fetch.py`, `rustxec/localize.py` | 3 | steps 1 and 2 of the RustXec pipeline (section 7.4): vulnerable and fixed snapshots of all 102 cases, ground truth per case, and the frozen `rustxec/cases.yaml`; see `rustxec/README.md` |
| `rustxec/run.py` | 5 | step 3: codegraph on the affected member of every snapshot; SARIF, a function/call-graph dump, timings per stage and per rule, graph size |
| `rustxec/score.py` | 5 | step 4: detection (rule, class, one hop), fix-awareness, triage rank, noise, coverage and the uncovered-case list, per tool, with and without the anchor cases (`--set supplement` for the U supplement) |
| `sarif_norm.py` | 5 | every tool's SARIF as one finding shape, with the class (U/P/T/C) each rule speaks to |
| `tools/semgrep.py`, `tools/cargo_tools.py`, `tools/codeql.py` | 5 | the comparison tools on the same snapshots: Semgrep's Rust rules; clippy and cargo-geiger (`fetch` with network, then builds with `--network none`); CodeQL's Rust queries (network off) |
| `supplement/` | 5 | the U supplement of section 7.3 (unsound advisories and Rudra's bugs): index, frozen `cases.yaml`; see `supplement/README.md` |
| `synthetic.py` | 5 | RQ1 (a): per-rule precision and recall on `repos/vuln-samples`, and every tool's class-level precision there |
| `dbench.py` | 5 | the D benchmark of section 7.5: a calling and a non-calling downstream crate per advisory with affected functions, against cargo-audit |
| `tservices.py` | 5 | the T supplement: taint findings on three open-source web services, labelled in `tservices/labels.yaml` |
| `rq2.py` | 5 | clippy sites the reachability filter drops, the D2 split of vulnerable-dependency alerts, cargo-geiger counts |
| `scale.py` | 5 | RQ3: the scalability table, depth-bound sensitivity, and the networkx baseline |
| `figures.py` | 5 | the SVG figures of `docs/evaluation.md` |
| `robustness.py` | 5 | detection under ground truths that need no machine review (automatic, untouched cases only, advisory-named functions), and the cases whose outcome a review decides |
| `review_checklist.py` | 5 | one checklist (`corpus/review-checklist.md`) of the machine reviews and labels awaiting human confirmation, each with its evidence: advisory, curated against automatic ground truth, the fix diff, or a label's evidence path and source |

Tools that need a Rust toolchain run through `scripts/cargo-docker` (clippy, cargo-geiger) and
`scripts/codegraph-extract-docker`; both mount the repository into the official `rust` image.
The extractor's `code` subcommand downloads the dependencies of whatever it analyzes into the
`codegraph-cargo-registry` volume (sources only; nothing is built) and is capped at 2 GB of memory
(`CODEGRAPH_EXTRACT_MEMORY`), so analyze a large workspace one member at a time.

## Phase 5: reproducing the evaluation

`docs/evaluation.md` is written from the files these steps leave in `eval/results/`. Pins: RustXec
index `83a893b`, advisory-db `965bf9ad`, rule catalogue 0.3.0 (digest in every SARIF), codegraph
0.4.0, extractor 0.2.0 (rust-analyzer 0.0.358) with Rust 1.99.1, Semgrep 1.187.0 with
semgrep-rules `a5ad1714`, clippy 0.1.99, cargo-geiger 0.14.0, cargo-audit 0.22.2, CodeQL 2.27.6.

One-time setup, besides the Phase 3 corpus:

```bash
backend/.venv/bin/pip install -r eval/requirements.txt          # networkx, matplotlib
docker build -t codegraph-eval-build eval/tools                  # image for clippy, geiger, CodeQL
python3 -m venv eval/corpus/tools/semgrep-venv && eval/corpus/tools/semgrep-venv/bin/pip install semgrep==1.187.0
git clone https://github.com/semgrep/semgrep-rules eval/corpus/tools/semgrep-rules   # then check out a5ad1714
# CodeQL: see the header of eval/tools/codeql.py (bundle URL and checksum)
```

Then, from `backend/` with the extractor variables of the top of this file plus
`ADVISORY_DB_OFFLINE=true` (each step is resumable and skips what already succeeded):

```bash
P=.venv/bin/python
$P ../eval/rustxec/run.py --smallest-first                                     # codegraph, RustXec
$P ../eval/rustxec/run.py --cases ../eval/supplement/cases.yaml --corpus ../eval/corpus/supplement \
   --out ../eval/corpus/runs/supplement --smallest-first                       # codegraph, U supplement
$P ../eval/synthetic.py setup
$P ../eval/rustxec/run.py --cases ../eval/corpus/synthetic/cases.yaml --corpus ../eval/corpus/synthetic \
   --out ../eval/corpus/runs/synthetic --snapshot vuln                         # codegraph, synthetic
$P ../eval/tools/semgrep.py                                                    # and the same --cases/--corpus/--out
                                                                               # variants (--all-files for synthetic)
$P ../eval/tools/cargo_tools.py fetch && $P ../eval/tools/cargo_tools.py clippy
$P ../eval/tools/cargo_tools.py geiger --classes U
$P ../eval/tools/codeql.py --classes TC --in-scope-only                       # CodeQL as scoped in the report
$P ../eval/tools/codeql.py --cases ../eval/corpus/synthetic/cases.yaml --corpus ../eval/corpus/synthetic \
   --classes S --out ../eval/corpus/runs/codeql-synthetic --snapshot vuln
$P ../eval/dbench.py generate && $P ../eval/dbench.py lock && $P ../eval/dbench.py audit && $P ../eval/dbench.py scan
$P ../eval/tservices.py scan
$P ../eval/scale.py depth
# scoring and tables (no Docker)
$P ../eval/rustxec/score.py && $P ../eval/rustxec/score.py --set supplement
$P ../eval/synthetic.py score && $P ../eval/dbench.py report && $P ../eval/tservices.py report
CODE_FACTS=off $P ../eval/rq2.py && $P ../eval/scale.py table && $P ../eval/figures.py && $P ../eval/robustness.py
```

The Docker VM of the evaluation machine has 3.8 GB, shared with Neo4j: run the Docker steps one at a
time, with the extractor at `CODEGRAPH_EXTRACT_MEMORY=1800m` and the build tools at
`CODEGRAPH_EVAL_MEMORY=2000m` (a 2 GB extractor beside a busy Neo4j once exhausted the VM). All
timings use a monotonic clock, so a machine that sleeps does not inflate them; keep it awake
(`caffeinate -i`) to keep the wall-clock time down. The scalability timings come from the RustXec
run, which shared the machine with the Semgrep run on the host and, for two small snapshots, with a
CodeQL trial (docs/evaluation.md, section 7.1).

## Phase 3 results (2026-11-11)

`receivers.py` on the three crates of `corpus/deps/` (extractor 0.2.0, rust-analyzer 0.0.358):

| Crate | External nodes with `?::`, tree-sitter | with the extractor | Call sites inside macro invocations | Functions analyzed |
|---|---|---|---|---|
| fd 7.4.0 | 149 of 216 (69.0 %) | 14 of 288 (4.9 %) | 351 | 133 of 136 |
| ripgrep 11.0.2 | 355 of 654 (54.3 %) | 28 of 731 (3.8 %) | 1 662 | 1 746 of 1 775 |
| zola 0.9.0 | 233 of 447 (52.1 %) | 13 of 517 (2.5 %) | 4 278 | 583 of 585 |

What is left are calls in functions rust-analyzer does not analyze (cfg-disabled code), where the
tree-sitter facts stand.

`anchors.py --phase 3`, each on the affected workspace member of its vulnerable snapshot:

| Case | Rule | Result |
|---|---|---|
| tar RUSTSEC-2021-0080 | path-traversal | detected, `EntryFields::unpack_in` (13 findings in the crate) |
| hyper-staticfile RUSTSEC-2022-0072 | open-redirect | detected, `ResponseBuilder::build` (the only finding) |
| trillium-http RUSTSEC-2024-0009 | header-injection | detected, `Conn::write_headers` (3 findings) |
| hyper RUSTSEC-2021-0079 | overflow-candidate | detected, `ChunkedState::read_size` (10 findings) |
| smallvec RUSTSEC-2021-0003 | overflow-candidate | detected, `SmallVec::insert_many` (24 findings) |
| gix-transport RUSTSEC-2024-0335 | command-injection | missed: the argument is handed to `gix_command::Prepare::arg`, and the `Command` call is in that sibling crate, outside the member |
| gix-fs RUSTSEC-2024-0350 | path-traversal | missed: the path is built in gix-fs, the filesystem calls are in gix-worktree, outside the member |
| tokio RUSTSEC-2021-0124 | (labelled function) | located: `tokio::sync::oneshot::Receiver::close` is `crate.sync.oneshot.Receiver.close` in the graph; no rule is expected to see the race |

Five of the seven cases with a rule are detected. These are smoke tests on cases chosen because a
rule should find them, and the rules were adjusted while running them (reader sources, the
`Location`-by-name sink, the split header line); they are not evidence of recall and must be
reported apart from the other RustXec cases (docs/build-plan.md section 7.8).

## Corpus

`eval/corpus/` is gitignored. It holds:

- `deps/`: ripgrep 11.0.2, fd 7.4.0 and zola 0.9.0 (shallow clones) with their `cargo audit` reports;
- `anchors/`: one checkout per anchor case at the commit before the fix, made with
  `git clone --filter=blob:none --no-checkout` and `git checkout <fix>~1` (openssl at tag
  `openssl-v0.10.65`, the last vulnerable release, because the fix came through a pull request).
  Nothing in them is built or run; the scripts only parse the source.

- `rustxec/`: one directory per RustXec case with a shallow bare repository and the `vuln` and
  `fixed` worktrees (1.6 GB), written by `rustxec/fetch.py`.

The RustXec index (`eval/rustxec/metadata.csv`) is the source of the fix commits.
