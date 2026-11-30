"""Write one checklist of the machine reviews and labels that await human confirmation.

Every item shows what is needed to judge it, next to the verdict:

- the T supplement labels (eval/tservices/labels.yaml): the label and its reason, the finding's
  evidence path, and the source around every step of the path at the pinned commit;
- the reviewed cases of RustXec and of the U supplement (`review` in eval/rustxec/cases.yaml and
  eval/supplement/cases.yaml): the verdict, the curated ground truth against the automatic one
  (kept, dropped, added by hand), the advisory text, and the fix diff split into the hunks that
  touch the kept ground truth (shown) and the rest (folded).

    backend/.venv/bin/python eval/review_checklist.py      # eval/corpus/review-checklist.md

Each item has a checkbox and a notes line. An existing checklist is never overwritten without
--force, so ticks and notes survive. Nothing in the reviewed files is changed here: confirmations
are copied into the `by` fields afterwards, and a change to ground truth is recorded under
`amendments` (the freeze rule of eval/rustxec/README.md).
"""
import argparse
import csv
import datetime
import json
import re
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "eval" / "rustxec"))
from localize import drop_reason  # noqa: E402, I001, RUF100

OUT = ROOT / "eval" / "corpus" / "review-checklist.md"
ADVISORY_DB = ROOT / "backend" / ".advisory-db"
TSERVICES = ROOT / "eval" / "tservices"
TS_CORPUS = ROOT / "eval" / "corpus" / "tservices"
SHOW = "backend/.venv/bin/python eval/rustxec/localize.py"
SETS = [  # prefix, title, cases, index, corpus, extra --show options
    ("X", "RustXec", ROOT / "eval/rustxec/cases.yaml", ROOT / "eval/rustxec/metadata.csv",
     ROOT / "eval/corpus/rustxec", ""),
    ("U", "U supplement", ROOT / "eval/supplement/cases.yaml", ROOT / "eval/supplement/unsound.csv",
     ROOT / "eval/corpus/supplement", " --metadata eval/supplement/unsound.csv --corpus eval/corpus/supplement"),
]
KEPT_CAP, REST_CAP, ADDED_CAP, SOURCE_CAP = 400, 250, 60, 160   # lines shown before cutting
GAP = 40              # steps of a path this close in one file are shown with everything between them
DROPPED_FOLD = 12     # more dropped entries than this go in a folded table
HUNK = re.compile(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
STEP = re.compile(r"^(.+?):(\d+) (.*)$")


def fence(text: str, lang: str = "") -> str:
    """A fenced block whose fence is longer than any backtick run in `text`."""
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    ticks = "`" * max(3, longest + 1)
    return f"{ticks}{lang}\n{text.rstrip()}\n{ticks}"


def cut(lines: list[str], cap: int, more: str) -> str:
    if len(lines) <= cap:
        return "\n".join(lines)
    return "\n".join([*lines[:cap], f"... {len(lines) - cap} more lines; {more}"])


def folded(summary: str, body: str, *, open_: bool = False) -> str:
    return f"<details{' open' if open_ else ''}><summary>{summary}</summary>\n\n{body}\n\n</details>"


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True).stdout


def checkbox(what: str) -> list[str]:
    return [f"- [ ] **I agree** with {what}", "- **Notes** (what should change, if anything): ", ""]


# ---------------------------------------------------------------------------------------- diffs


def split_diff(diff: str) -> list[dict]:
    """A unified diff -> [{old, new, hunks: [{text: [lines], touched: {old line numbers}}]}]. An
    insertion touches the old lines on both sides of it."""
    files: list[dict] = []
    cur: dict | None = None
    hunk: dict | None = None
    n = 0
    for line in diff.splitlines():
        if line.startswith("diff --git "):
            cur = {"old": None, "new": None, "hunks": []}
            files.append(cur)
            hunk = None
            continue
        if cur is None:
            continue
        if hunk is None and line.startswith(("--- ", "+++ ")):
            target = line[4:].split("\t")[0]
            path = None if target == "/dev/null" else target[2:]
            cur["old" if line[0] == "-" else "new"] = path
            continue
        m = HUNK.match(line)
        if m:
            hunk = {"text": [line], "touched": set()}
            cur["hunks"].append(hunk)
            n = int(m[1])
            continue
        if hunk is None:
            continue
        hunk["text"].append(line)
        if line.startswith("-"):
            hunk["touched"].add(n)
            n += 1
        elif line.startswith("+"):
            hunk["touched"].update({max(n - 1, 1), n})
        elif not line.startswith("\\"):
            n += 1
    return files


def entry_key(e: dict) -> tuple:
    return e.get("file"), e.get("function") or tuple(e.get("lines") or ())


def touches(path: str | None, touched: set[int], e: dict) -> bool:
    if not path or e.get("file") != path:
        return False
    if not e.get("lines"):
        return True
    a, b = e["lines"]
    return any(a <= n <= b for n in touched)


def where(e: dict) -> str:
    if e.get("function"):
        return f"`{e['function']}`"
    return "whole file" if not e.get("lines") else "region outside a function"


def gt_row(status: str, e: dict) -> str:
    outside = " (outside the member)" if e.get("outside_member") else ""
    return f"| {status} | `{e['file']}`{outside} | {where(e)} | {lines_of(e)} |"


def lines_of(e: dict) -> str:
    return f"{e['lines'][0]}–{e['lines'][1]}" if e.get("lines") else "all"


# ------------------------------------------------------------------------------------ cases


def case_item(label: str, case: dict, row: dict, record: dict, auto: dict | None,
              repo: Path, show: str) -> tuple[str, int]:
    """The checklist item of one reviewed case, and the size of its full diff in lines."""
    review = case["review"]
    verdict = review["verdict"]
    word = re.split(r"[:,]", verdict, maxsplit=1)[0].strip()
    out = [f"### {label}. {case['id']} · {row.get('package', '?')} · verdict: {word}", ""]
    out += checkbox("the verdict and the curated ground truth below")
    out += [f"**Claude's verdict** ({review.get('date')}): {verdict}", ""]
    facts = [(f"**Fix:** {record.get('link')} ({record.get('resolved_by')}); vulnerable snapshot "
             f"`{str(case.get('vuln_rev'))[:10]}`, fixed `{str(case.get('fixed_rev'))[:10]}`, member "
             f"`{case.get('member') or '(repository root)'}`."),
             (f"**Granularity:** {case.get('granularity')}; **source:** {case.get('source')}; "
             f"**excluded:** {case.get('excluded') or 'no'}.")]
    if case.get("shared_fix_with"):
        facts.append(f"**Shares its fix with:** {case['shared_fix_with']}.")
    rules = ", ".join(case.get("expected_rules") or []) or "none"
    facts.append(f"**Expected rules** (frozen, not part of this check): {rules}. {case.get('expected_reason', '')}")
    out += ["  \n".join(facts), ""]

    curated = case.get("ground_truth") or []
    automatic = (auto or {}).get("diff", {}).get("ground_truth") or (auto or {}).get("ground_truth") or []
    auto_keys = {entry_key(e) for e in automatic}
    cur_keys = {entry_key(e) for e in curated}
    rows = [("kept", e) for e in curated if entry_key(e) in auto_keys and e.get("file")]
    rows += [("**added by hand**", e) for e in curated if entry_key(e) not in auto_keys and e.get("file")]
    dropped = [("dropped", e) for e in automatic if entry_key(e) not in cur_keys]
    if len(dropped) <= DROPPED_FOLD:
        rows, dropped = rows + dropped, []
    table = ["| | File | Function or region | Lines |", "|---|---|---|---|"]
    out += ["**Ground truth, curated against automatic** (line numbers are in the vulnerable snapshot):", "",
            *table, *(gt_row(s, e) for s, e in rows)]
    out += [f"| advisory names it, not found in the code | | `{e.get('advisory_path')}` | |"
            for e in curated if not e.get("file")]
    if not rows and not curated:
        out.append("| (empty) | | | |")
    out.append("")
    if dropped:
        out += [folded(f"Dropped from the automatic list: {len(dropped)} entries",
                       "\n".join([*table, *(gt_row(s, e) for s, e in dropped)])), ""]

    advisory = ADVISORY_DB / "crates" / row.get("package", "?") / f"{case['id']}.md"
    text = advisory.read_text() if advisory.exists() else f"(no advisory text at {advisory})"
    out += [folded("Advisory text", fence(text, "markdown"), open_=True), ""]

    if record.get("status") != "ok" or not (repo / "HEAD").exists():
        out += ["*(no snapshot: the case could not be fetched)*", ""]
        return "\n".join(out), 0
    diff = git(repo, "diff", "--no-color", "--no-ext-diff", "--no-textconv", "-M", "-w", "-U3",
               record["vuln_rev"], record["fixed_rev"])
    kept_entries = [e for e in curated if e.get("file")]
    shown, rest, skipped, hit = [], [], [], set()
    for f in split_diff(diff):
        path = f["old"] or f["new"]
        reason = drop_reason(f["new"] or f["old"] or "")
        if reason:
            skipped.append(f"`{f['new'] or f['old']}` ({reason})")
            continue
        header = f"--- {f['old'] or '/dev/null'}\n+++ {f['new'] or '/dev/null'}".split("\n")
        mine = [h for h in f["hunks"] if any(touches(f["old"], h["touched"], e) for e in kept_entries)]
        for e in kept_entries:
            if any(touches(f["old"], h["touched"], e) for h in f["hunks"]):
                hit.add(entry_key(e))
        others = [h for h in f["hunks"] if h not in mine]
        if mine:
            shown += header + [t for h in mine for t in h["text"]]
        if others:
            rest += header + [t for h in others for t in h["text"]]
        if not f["hunks"] and path:
            rest.append(f"(no text change shown: {path})")
    full = f"`{show} --show {case['id']}`"
    out += ["**Fix diff, hunks that touch the kept ground truth:**", ""]
    out += [fence(cut(shown, KEPT_CAP, f"the full diff: {full}"), "diff") if shown else "*(none)*", ""]
    if rest:
        out += [folded(f"Other hunks: dropped functions and code outside the ground truth ({len(rest)} lines)",
                       fence(cut(rest, REST_CAP, f"the full diff: {full}"), "diff")), ""]
    if skipped:
        out += [f"Files left out (not where vulnerable code lives): {', '.join(skipped)}.", ""]
    missing = [e for e in kept_entries if entry_key(e) not in hit]
    for e in missing:
        try:
            src = git(repo, "show", f"{record['vuln_rev']}:{e['file']}").splitlines()
        except subprocess.CalledProcessError:
            continue
        a, b = e.get("lines") or (1, len(src))
        body = [f"{i:5} | {src[i - 1]}" for i in range(a, min(b, len(src)) + 1)]
        out += [folded(f"Source of `{e.get('function') or e['file']}` (not changed by the fix), "
                       f"vulnerable snapshot lines {a}–{b}", fence(cut(body, ADDED_CAP, full), "rust")), ""]
    out += [f"Full diff: {full}", ""]
    return "\n".join(out), diff.count("\n")



# --------------------------------------------------------------------------------- tservices


def source_excerpt(root: Path, steps: list[tuple[str, int]]) -> str:
    """The lines around every step, per file in order of first appearance; `>` marks a step."""
    blocks, order = [], []
    marked: dict[str, set[int]] = {}
    for file, line in steps:
        if file not in marked:
            order.append(file)
        marked.setdefault(file, set()).add(line)
    for file in order:
        path = root / file
        if not path.exists():
            blocks.append(f"// {file}: not in the checkout")
            continue
        src = path.read_text(errors="replace").splitlines()
        ranges: list[list[int]] = []
        for line in sorted(marked[file]):
            a, b = max(line - 3, 1), min(line + 3, len(src))
            if ranges and a <= ranges[-1][1] + GAP:   # show the code between nearby steps: the checks live there
                ranges[-1][1] = max(ranges[-1][1], b)
            else:
                ranges.append([a, b])
        blocks.append(f"// {file}")
        for i, (a, b) in enumerate(ranges):
            if i:
                blocks.append("      ...")
            blocks += [f"{'>' if n in marked[file] else ' '}{n:5} | {src[n - 1]}" for n in range(a, b + 1)]
    return cut(blocks, SOURCE_CAP, "open the file for the rest")


def tservice_items() -> list[tuple[str, str]]:
    """(index row, item) per label, the label `tp` first."""
    findings = json.loads((TSERVICES / "findings.json").read_text())
    labels = (yaml.safe_load((TSERVICES / "labels.yaml").read_text()) or {}).get("labels", [])
    by_fp = {f["fingerprint"]: (name, svc, f) for name, svc in findings.items() for f in svc["taint"]}
    ordered = sorted(labels, key=lambda lab: lab["label"] != "tp")   # stable: the real one first
    items = []
    for i, lab in enumerate(ordered, 1):
        name, svc, f = by_fp.get(lab["fingerprint"], (lab.get("service"), {}, {}))
        out = [f"### T-{i}. {name} · {lab['rule']} at {lab.get('at')} · Claude's label: {lab['label']}", ""]
        out += checkbox("this label")
        out += [f"**Claude's label:** `{lab['label']}`: {lab['reason']}", ""]
        if not f:
            out += ["*(the finding is not in findings.json any more: rerun the scan)*", ""]
            items.append((f"| T-{i} | {name} | {lab['rule']} | {lab.get('at')} | {lab['label']} |", "\n".join(out)))
            continue
        out += [f"**Finding** ({f['severity']}, {f['confidence']} confidence): {f['message']}", "",
                "**Evidence path**, from the input to the risky call:", ""]
        out += [f"{n}. {step}" for n, step in enumerate(f["path"], 1)] + [""]
        steps = [(m[1], int(m[2])) for s in f["path"] if (m := STEP.match(s))]
        out += [f"**Source at the pinned commit** `{svc['commit'][:10]}` (`>` marks a step of the path):", "",
                fence(source_excerpt(TS_CORPUS / name, steps), "rust"), ""]
        items.append((f"| T-{i} | {name} | {lab['rule']} | {lab.get('at')} | {lab['label']} |", "\n".join(out)))
    return items


# --------------------------------------------------------------------------------------- main


def build() -> str:
    today = datetime.date.today().isoformat()
    sections, counts = [], []
    t_items = tservice_items()
    counts.append(("T", "Web-service labels (`eval/tservices/labels.yaml`)", len(t_items),
                   "is the warning a real problem an outsider could trigger?"))
    t_index = ["| # | Service | Rule | At | Claude's label |", "|---|---|---|---|---|"] + [row for row, _ in t_items]
    sections.append("## T. Web-service labels\n\n"
                    "Judge each warning: can input an outsider controls reach the risky call, with no check on "
                    "the way that makes it safe? Yes is `tp`, no is `fp`, can't tell is `unsure`. The services "
                    "are checked out under `eval/corpus/tservices/`.\n")
    sections += [body for _, body in t_items]
    for prefix, title, cases_path, index_path, corpus, extra in SETS:
        doc = yaml.safe_load(cases_path.read_text())
        with index_path.open(encoding="utf-8-sig", newline="") as fh:
            index = {r["id"]: r for r in csv.DictReader(fh)}
        fetch = json.loads((corpus / "fetch.json").read_text())
        loc = json.loads((corpus / "localize.json").read_text())
        reviewed = [c for c in doc["cases"] if c.get("review")]
        rel = cases_path.relative_to(ROOT).as_posix()
        counts.append((prefix, f"{title} reviews (`{rel}`)", len(reviewed),
                       "does the ground truth point at the code the advisory is about?"))
        sections.append("\n".join([
            f"## {prefix}. {title} reviews", "",
            ("Judge each case: do the curated functions point at the code the advisory is about? A `noisy` "
            "verdict means Claude removed side changes (renames, call-site updates, refactors) from the automatic "
            "list; check that nothing removed is the bug itself and that nothing kept is a side change. A "
            f"`wrong` verdict means Claude replaced the automatic list. Disagreements go into `{rel}` as "
            "`amendments`, never as silent edits."), ""]))
        rows = ["| # | Case | Crate | Verdict | Diff lines |", "|---|---|---|---|---|"]
        for i, case in enumerate(reviewed, 1):
            body, size = case_item(f"{prefix}-{i}", case, index.get(case["id"], {}),
                                   fetch.get(case["id"], {}), loc.get(case["id"]), corpus / case["id"] / "repo.git",
                                   SHOW + extra)
            word = re.split(r"[:,]", case["review"]["verdict"], maxsplit=1)[0].strip()
            rows.append(f"| {prefix}-{i} | {case['id']} | {index.get(case['id'], {}).get('package', '?')} | "
                        f"{word} | {size:,} |")
            sections.append(body)
        sections.insert(len(sections) - len(reviewed), "\n".join(rows) + "\n")
        print(f"{title}: {len(reviewed)} reviewed cases", flush=True)
    sections.insert(1, "\n".join(t_index) + "\n")

    head = [
        "# Review checklist", "",
        (f"Generated {today} by `eval/review_checklist.py`. These are the judgments Claude made during the "
        "evaluation and marked \"pending human confirmation\". Each item shows the verdict next to what you need "
        "to judge it."), "",
        "**How to use it:**", "",
        ("1. Work through the items in any order. Tick **I agree** when the verdict holds; otherwise write in "
        "**Notes** what should change (for example \"keep `foo::bar`, it is the bug\" or \"this is `tp`: ...\")."),
        ("2. Partway or at the end, ask Claude to apply the checklist: ticked items get your name in their `by` "
        "field, notes become corrections (as `amendments` in the cases files), and the scores, figures and "
        "`docs/evaluation.md` are regenerated."),
        "3. Regenerating this file with `--force` loses your ticks and notes.", "",
        "| Section | What you check | Items | The question |", "|---|---|---|---|"]
    head += [f"| {p} | {what} | {n} | {q} |" for p, what, n, q in counts]
    head += ["", ("Diffs are shortened: the hunks that touch the kept ground truth are shown, the rest are folded, "
             "and every case ends with the command that prints the whole diff."), ""]
    return "\n".join(head) + "\n" + "\n\n".join(sections) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, default=OUT)
    ap.add_argument("--force", action="store_true", help="overwrite an existing checklist (loses ticks and notes)")
    args = ap.parse_args()
    if args.out.exists() and not args.force:
        print(f"{args.out} exists; pass --force to overwrite it (ticks and notes are lost)", file=sys.stderr)
        return 1
    text = build()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(text)
    print(f"wrote {args.out} ({text.count(chr(10)):,} lines)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
