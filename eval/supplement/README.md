# U supplement: unsound advisories and Rudra bugs

The second test set for class U (unsafe code). RustXec excludes the RustSec advisories marked
`informational = "unsound"` by construction (89 in its window), and those are the cases that
unsafe-focused graph rules fit best. So docs/build-plan.md section 7.3 ("Gaps that need
supplements") and section 7.8 require a second U set, "scored with the same protocol but reported
separately". The set is made of the `unsound` advisories that carry a fix link, plus the Rudra bugs
(github.com/sslab-gatech/Rudra-PoC) that have a RustSec id. Section 7.3 also asks that U4
(`unsafe-send-sync-impl`) be evaluated on Rudra's Send/Sync variance bugs, so every Rudra case
records its Rudra bug class.

Steps 1 and 2 of the RustXec pipeline (section 7.4) are reused unchanged: `eval/rustxec/fetch.py`
and `eval/rustxec/localize.py` run on this set's own index. Nothing from a cloned repository was
built or executed. No analyzer was run on these snapshots, and no rule or finding was consulted,
before `expected_rules` was frozen (section 7.8, condition 1).

| File | What it is |
|---|---|
| `index.py` | Builds the index from the pinned advisory-db and Rudra-PoC; clones Rudra-PoC on first use |
| `unsound.csv` | The index: the 15 columns of `eval/rustxec/metadata.csv`, then `source_set`, `rudra_class`, `rudra_bugs`, `rudra_poc`, `shared_fix_with` |
| `candidates.csv` | Every candidate, with the step that kept or dropped it and its fix links |
| `overrides.toml` | Hand resolutions for fetch.py (`--overrides`): one fix link, two workspace members, each with its reason |
| `cases-header.txt` | The comment block at the top of `cases.yaml` (freeze rule, fields) |
| `cases.yaml` | The curated, frozen record per case, in RustXec's format plus `source_set`, `rudra_class`, `shared_fix_with` |

## Sources

| Source | Pin |
|---|---|
| advisory-db | `backend/.advisory-db` at `965bf9ad083b58e6340d65829d85217b18be9290` (read only, never updated; `index.py` refuses another commit) |
| Rudra-PoC | `eval/corpus/supplement/Rudra-PoC` at `6226dd030fffbed5601099cb0e24f73e4150a7f5` (master on 2026-11-25), shallow clone with fetch.py's git settings. Only the TOML block at the top of each `poc/*.rs` is read |

## Selection rule

1. Candidates: (a) every advisory under `crates/` with `informational = "unsound"`; (b) every
   Rudra-PoC entry (`poc/*.rs`) whose metadata names a `rustsec_id`. Unnumbered drafts
   (`RUSTSEC-0000-0000`) are not counted.
2. Drop withdrawn advisories.
3. Keep an advisory only if its `url` or `references` hold a fix link. A fix link is a github.com
   commit or pull-request URL, or a commit or merge-request URL on gitlab.com or a self-hosted
   GitLab on a `gitlab.*` host. Links into the `RustSec/advisory-db` repository are the advisory's
   own submission and do not count. The advisory text is not searched.
4. Drop ids that are already in `eval/rustxec/metadata.csv`.
5. Merge (a) and (b) by id. `source_set` is `unsound`, `rudra` or `both`.

No date window is applied: nothing in the protocol depends on the date, and the pinned
advisory-db fixes the upper end. A case's fix links are its links in the order url, then
references, with fragments and duplicates removed. fetch.py uses the first and records the
others.

`rudra_class` comes from the PoC metadata. `send-sync-variance` is bug class SendSyncVariance.
`panic-safety` is PanicSafety. `unsafe-dataflow` covers the other patterns of Rudra's
UnsafeDataflow checker (UninitExposure, HigherOrderInvariant, Other found by it). `other` is a
manual find outside these. `rudra_bugs` keeps the raw labels in Rudra-PoC's notation
(e.g. `SV-SV 5`).

What each step dropped (`index.py` prints this; `candidates.csv` lists every id):

| Step | unsound (a) | Rudra (b) | union |
|---|---|---|---|
| candidates | 228 | 129 | 326 |
| withdrawn | 1 | 1 | 2 |
| no GitHub/GitLab link at all (crates.io, docs.rs, codeberg, none) | 10 | 4 | 14 |
| GitHub/GitLab links, but only to a repository, file, release, compare view, discussion or security advisory | 15 | 0 | 15 |
| only links into RustSec/advisory-db | 2 | 0 | 2 |
| issue links only | 120 | 118 | 210 |
| already in RustXec | 0 | 0 | 0 |
| **selected** | **80** | **6** | **83** |

The selected 83 are unsound only 77, Rudra only 3 and both 3. 16 of the 129 Rudra ids are RustXec
cases. All 16 had already been dropped at step 3: their advisories link only an issue, and the
RustXec authors found the fix commits by other means. 36 Rudra-PoC files carry no RustSec id.

**Rudra coverage is thin under this rule.** Only 6 of the 129 Rudra advisories link a fix: 3
Send/Sync variance (lock_api, parc, v9), 2 uninitialized exposure (csv-sniffer, flumedb) and 1
panic safety (glsl-layout). The other 118 link only the GitHub issue that Rudra filed. Section
7.3's U4 evaluation on Rudra's Send/Sync bugs therefore rests on 3 Rudra cases, plus 2 non-Rudra
Send/Sync advisories (event-listener, tokio). Following each issue to the commit or pull request
that closed it would be mechanical (the GitHub issue timeline). It is not part of the rule, and it
would cost about 120 unauthenticated API requests.

Four fixes are shared by several advisories (`shared_fix_with`): crossbeam pull request #458
(-0019, -0020, -0021), diesel #5042 (-0111, -0134, -0135), oneringbuf #3 (mutringbuf -0142,
oneringbuf -0143) and zstd-rs commit 781ea45 (-0393, -0401).

## Fetch result (2026-11-25)

All 83 cases were rebuilt and none failed. `eval/corpus/supplement/` holds them (1.2 GB,
gitignored), in the layout of `eval/corpus/rustxec/`. 56 GitHub API requests were made, all
cached in `api-cache.json`.

| Link in the index | Cases | Resolution |
|---|---|---|
| GitHub pull request | 60 | `merge_commit_sha`; 2 never merged: borsh #136 (closed) and atty #51 (open), whose head commit is the fixed snapshot |
| GitHub commit | 21 | used as is |
| GitLab commit | 2 | used as is: array-macro on gitlab.com, redox_uefi_std on gitlab.redox-os.org |

The vulnerable revision is:

| Vulnerable revision | Cases |
|---|---|
| first parent of a merge commit | 35 |
| parent of the fix commit | 29 |
| parent of a squash commit | 13 |
| the commit before a rebase-merged series | 6: skiplist (19 commits), crossbeam ×3 (16), atty (6), tokio -0023 (3) |

Hand resolutions (`overrides.toml`):

| Case | Note |
|---|---|
| RUSTSEC-2026-0306 faster-hex | The first link, pull request #72, is the 1.0 rewrite, and its parent is the merge of #74, so the first "vulnerable" snapshot was already fixed (found in the review below). The advisory's second link, #74 (the 0.10.1 backport the advisory names as the fix), is used instead. To be confirmed. |
| RUSTSEC-2026-0191 solana_rbpf | Renamed solana-sbpf; the fix is in anza-xyz/sbpf, whose root package is `solana-sbpf`. Member set to the root. |
| RUSTSEC-2026-0142 mutringbuf | The archived predecessor of oneringbuf; its fix link is the oneringbuf pull request. Member set to the root. Same snapshots as RUSTSEC-2026-0143. |

## Localization

All 83 cases go through the diff route; the advisory route is used for none. The index leaves
`affected.functions` empty and keeps the advisory's function list in `affected` instead. This is
deliberate. RustXec's README decided that function lists taken from advisory-db are a cross-check,
not ground truth. Its own advisory route (16 cases) depended on how each advisory's TOML happened
to be written: pyo3's inline `functions = {..}` landed in `affected`, outside the route. So
`localize.py` records the advisory's functions in `localize.json` under `advisory_db`, as it did for
RustXec. 51 cases name 124 functions. 108 map to a function of the vulnerable snapshot, and 82 of
those are in the diff-derived ground truth. 45 cases map at least one function, and 37 have at
least one of them in the diff ground truth.

What the filter dropped, over all cases: 475 comment-or-import hunks, 140 test files, 76 test
hunks, 32 manifests, 21 example files, 11 changelogs, 11 CI or configuration files, 9 doc files,
3 lockfiles and 1 bench file.

Large refactor (RustXec's threshold: more than 15 functions or more than 8 Rust files after
filtering): 17 fixes crossed it, a much larger share than in RustXec (5 of 86). The main causes are
multi-advisory pull requests (diesel, crossbeam), release merges and rewrites. Each was reviewed:

| Outcome | Cases |
|---|---|
| narrowed by hand from the advisory text, kept with `source: manual` | 13: skiplist, zstd-safe -0406, salsa, memmap2, diesel ×3, i_tree, i_triangle, xous, crossbeam-queue, crossbeam-channel, actix-service |
| automatic exclusion stands | 2: cassandra-cpp (lifetimes threaded through 99 functions), libpulse-binding (33 callback proxies, all equally the bug, none can be singled out) |
| excluded for another reason | 1: crossbeam -0020 (below) |
| fix link re-chosen by hand, then small | 1: faster-hex |

Ground truth outside the workspace member (section 7.5 ingests the member only). Some entries of
fyrox-core -0435 (`fyrox-impl`), libafl -0424 (`libafl_bolts`) and rust-i18n-support -0007 (the
root crate) carry `outside_member: true`. Each of these cases also has entries inside the member.

## cases.yaml (frozen 2026-11-25, catalogue 0.3.0)

| | Count |
|---|---|
| Cases | 83, all class U |
| Rebuilt | 83 |
| Excluded | 4. Vulnerable code absent: zstd -0393 (the advisory covers zstd < 0.4.10; the 0.14.2 snapshot delegates to zstd-safe, which is -0401's case) and crossbeam -0020 (the umbrella crate is 0.7.3, inside the patched range, and only re-exports; its SegQueue code is -0021's case on the same snapshots). Large refactor: cassandra-cpp, libpulse-binding |
| Granularity (not excluded) | function 70, file 9 |
| Source | diff 61, manual 22 |
| In scope (non-empty `expected_rules`, not excluded) | **30**: unsound 24 of 77, Rudra 3 of 3, both 3 of 3 |

Expected rule, number of in-scope cases (a case can list several):

| Rule | Cases |
|---|---|
| `dangerous-unsafe-op` (U3) | 23 |
| `unsafe-send-sync-impl` (U4) | 5: lock_api, parc, v9 (the 3 Rudra Send/Sync variance cases) and event-listener, tokio -0023 |
| `unsafe-length-from-input` (T5) | 4 |
| `overflow-candidate` (P3) | 1 |

Rudra cases by class: all 3 send-sync-variance cases expect U4. Both unsafe-dataflow cases
(uninitialized exposure through `Vec::set_len`) and the single panic-safety case (`ptr::read`
duplication) expect U3.

Seven calls are marked "borderline" in `expected_reason`. Five are in scope: oneringbuf and
mutringbuf (the copy is in a direct callee, and the fix stops the source drop instead), vku (method
spelling `copy_from_nonoverlapping`), borsh (T5 through `Vec::from_raw_parts`; `sinks.yaml` lists
it, build-plan names only `from_raw_parts`) and array-macro (a hijacked auto-ref method supplies the
pointer that `ptr::write` uses). Two have an empty list: stackvector (a pub length field consumed
by `ptr::read` elsewhere) and atty (the advisory blames a misaligned raw deref).

`expected_rules` was decided with the rubric of `eval/rustxec/README.md`, "How
`expected_rules` was decided", applied literally and with the 102 frozen RustXec decisions as
precedents. The 49 cases with an empty list that are not excluded are coverage-only. Their reasons
name the mechanism and the near miss: aliasing and lifetime bugs, missing `unsafe` on a public fn,
FFI misuse, raw pointer deref and `offset`, `str::from_utf8_unchecked`, `drop_in_place`, among others.

### Review protocol

The sample was every fourth diff-localized case in index order (`unsound.csv`, newest first),
starting with the second, chosen before any verdict existed: 21 cases. For each, the advisory and
the diff were read and the automatic ground truth judged `correct`, `noisy: <what>` or
`wrong: <what>`. Result: **9 correct, 10 noisy, 2 wrong**. The noisy ones were narrowed and are
`source: manual`. The two wrong ones:

- pprof -0408: the misaligned `slice::from_raw_parts` is in `TempFdArrayIterator::next`, which
  the fix does not change. It was added by hand, with name and span from the parser.
- crossbeam -0020: the umbrella crate is outside the advisory's affected range. Excluded.

14 more cases were reviewed outside the sample because the automation flagged them: the 13 large
refactors not in the sample and zstd -0393, which shares its fix with -0401. Verdicts: 12 noisy,
1 wrong (zstd -0393, excluded), 1 correct but diffuse (libpulse-binding, kept excluded).

Every `review` entry is a machine review by Claude and says so in its `by` field. None has been
confirmed by a person. To confirm one, read `localize.py --show <id>` against the entry and
either leave it or record an amendment.

The `expected_rules` for all 83 cases, the sample reviews and the large-refactor narrowing were
proposed by four parallel Claude instances. They worked from one written brief: the rubric
verbatim, the rule definitions of build-plan section 3 and the RustXec precedents. The proposals
were then adjudicated case by case for consistency. Departures from the proposals:

- oneringbuf and mutringbuf marked borderline;
- borsh given T5 (borderline);
- zstd -0393 and crossbeam -0020 excluded;
- libpulse-binding kept excluded (the proposal was to lift the exclusion);
- pprof's ground truth corrected by hand;
- faster-hex re-fetched with the advisory's second link.

### Freeze rule

`expected_rules` is frozen at the date and catalogue version in each entry's `frozen` field. A
later change to `expected_rules`, `ground_truth` or `excluded` is appended to the top-level
`amendments` list with the case id, date, field, old value, new value and reason. It is never a
silent edit, and the entry keeps its original `frozen` stamp. Results on this set are reported
apart from RustXec. Detection, fix-awareness and rank are reported over the 30 in-scope cases, and
coverage over all 83 (or the 79 not excluded, stated as such), always together. Cases that share a
fix should also be reported once per distinct fix. The oneringbuf/mutringbuf pair in particular is
one bug on one snapshot.

## Reproducing

```bash
backend/.venv/bin/python eval/supplement/index.py           # unsound.csv, candidates.csv; clones Rudra-PoC if missing
backend/.venv/bin/python eval/rustxec/fetch.py --metadata eval/supplement/unsound.csv \
    --corpus eval/corpus/supplement --overrides eval/supplement/overrides.toml        # resumable
backend/.venv/bin/python eval/rustxec/localize.py --metadata eval/supplement/unsound.csv \
    --corpus eval/corpus/supplement --cases eval/supplement/cases.yaml --class U --freeze-date 2026-11-25 \
    --header eval/supplement/cases-header.txt --copy-columns source_set,rudra_class,shared_fix_with
backend/.venv/bin/python eval/rustxec/localize.py --metadata eval/supplement/unsound.csv \
    --corpus eval/corpus/supplement --show RUSTSEC-2020-0134                           # advisory + kept diff
```

On the existing `cases.yaml` the localize command adds nothing and rewrites nothing. It reports
the 24 entries whose curated ground truth or exclusion differs from the automatic result (22
`source: manual`, plus zstd -0393 and crossbeam -0020). On an empty `cases.yaml` it rebuilds the
automatic entries only. The frozen file is the record of the hand decisions.

The options used here (`--overrides` in fetch.py; `--class`, `--freeze-date`, `--header`,
`--copy-columns` in localize.py) default to RustXec's behaviour. With the scripts as they are now,
RustXec's `cases.yaml` and `localize.json` are reproduced byte for byte and its links resolve
identically.
