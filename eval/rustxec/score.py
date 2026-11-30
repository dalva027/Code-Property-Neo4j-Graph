"""RustXec step 4, score (docs/build-plan.md sections 7.4, 7.5 and 7.8): the metrics per case, per
class and per tool, written as markdown tables and a JSON file for the figures.

Inputs: the frozen cases.yaml, and per tool a run directory with `<id>/<snapshot>.sarif.json.gz`
and `runs.jsonl` (eval/rustxec/run.py for codegraph, eval/tools/*.py for the others). codegraph's
graph dump of each snapshot (`<id>/<snapshot>.graph.json.gz`) gives every tool's findings their
enclosing function and the call graph for one-hop detection. A tool whose run directory is missing
is left out of the tables.

Definitions (section 7.5):
- A finding *lands on* the ground truth when its file is a ground-truth file and its first line is
  inside a ground-truth function's span (function granularity), or anywhere in the file (file
  granularity). Ground truth outside the scanned member cannot be hit; it counts as missed.
- *Rule match* (codegraph only): a finding of one of the case's frozen `expected_rules` lands on
  the ground truth. *Class match*: a defect finding (not a rule that only reports that unsafe or
  FFI code exists) of the class of an expected rule lands on it; this is how other tools are
  scored. *One hop*: a class finding sits in a caller or callee of a ground-truth function,
  reported separately and never added to detection.
- *Fix-awareness*: the detecting findings, keyed by (rule, file, enclosing function), are all gone
  from the fixed snapshot (removed), or at least one is still there (still present).
- *Triage rank*: the expected rank of the first true finding among the tool's findings of the
  expected classes in the vulnerable snapshot, ordered by severity then confidence (codegraph) or
  SARIF level (others), with ties broken at random. MRR counts a miss as 0.
- *Noise*: defect findings per 1000 non-blank lines of Rust on the fixed snapshot.
Detection, fix-awareness and rank are over the in-scope subset (non-empty `expected_rules`, not
excluded); coverage over every case; both denominators appear together. The anchor cases of
section 7.6 were seen while the rules were tuned, so every table is also given without them.

    backend/.venv/bin/python eval/rustxec/score.py [--set rustxec|supplement]
"""
import argparse
import csv
import json
import re
import statistics
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "eval"))

from sarif_norm import CLASSES, CODEGRAPH, Functions, Norm, from_sarif, read_json

RUNS = ROOT / "eval" / "corpus" / "runs"
TOOLS = ("codegraph", "clippy", "semgrep", "codeql")
SETS = {
    "rustxec": {"cases": ROOT / "eval" / "rustxec" / "cases.yaml", "corpus": ROOT / "eval" / "corpus" / "rustxec",
                "metadata": ROOT / "eval" / "rustxec" / "metadata.csv", "out": ROOT / "eval" / "results" / "rustxec"},
    "supplement": {"cases": ROOT / "eval" / "supplement" / "cases.yaml",
                   "corpus": ROOT / "eval" / "corpus" / "supplement",
                   "metadata": ROOT / "eval" / "supplement" / "unsound.csv",
                   "out": ROOT / "eval" / "results" / "supplement"},
}
# The RustXec cases among the anchor cases of section 7.6 (phases 2 and 3): seen while rules were tuned.
ANCHORS = {"RUSTSEC-2024-0357", "RUSTSEC-2025-0005", "RUSTSEC-2024-0437", "RUSTSEC-2024-0401", "RUSTSEC-2025-0021",
           "RUSTSEC-2024-0343", "RUSTSEC-2021-0113", "RUSTSEC-2024-0335", "RUSTSEC-2024-0350", "RUSTSEC-2021-0080",
           "RUSTSEC-2022-0072", "RUSTSEC-2024-0009", "RUSTSEC-2021-0079", "RUSTSEC-2021-0003", "RUSTSEC-2021-0124"}
LINE_SUFFIX = re.compile(r"@\d+")


def run_dir(tool: str, which: str) -> Path:
    if tool == "codegraph":
        return RUNS / which
    return RUNS / (tool if which == "rustxec" else f"{tool}-{which}")


def last_records(path: Path) -> dict[tuple[str, str], dict]:
    out: dict[tuple[str, str], dict] = {}
    if (path / "runs.jsonl").exists():
        for line in (path / "runs.jsonl").read_text().splitlines():
            if line.strip():
                r = json.loads(line)
                out[(r["id"], r["snapshot"])] = r
    return out


@dataclass
class Truth:
    file: str | None          # relative to the member; None when outside it or unmapped
    span: tuple[int, int] | None
    function: bool
    outside: bool


def truth_of(case: dict) -> list[Truth]:
    member = case["member"]
    out = []
    for g in case["ground_truth"]:
        file = g.get("file")
        outside = bool(g.get("outside_member"))
        rel = None
        if file and not outside:
            if not member:
                rel = file
            elif file.startswith(member.rstrip("/") + "/"):
                rel = file[len(member.rstrip("/")) + 1:]
            else:
                outside = True
        lines = g.get("lines")
        out.append(Truth(rel, tuple(lines) if lines else None, bool(g.get("function")), outside))
    return out


def lands(n: Norm, truth: list[Truth], granularity: str) -> bool:
    for t in truth:
        if t.file is None or n.file != t.file:
            continue
        if granularity == "file" or t.span is None:
            if granularity == "file":
                return True
            continue
        if t.span[0] <= n.line <= t.span[1]:
            return True
    return False


def truth_functions(truth: list[Truth], fns: Functions) -> set[str]:
    out = set()
    for t in truth:
        if t.function and t.file and t.span:
            starts = [f for f in fns.by_file.get(t.file, ()) if f["start"] == t.span[0]]
            q = starts[0]["qname"] if starts else fns.innermost(t.file, t.span[0])
            if q:
                out.add(q)
    return out


def expected_rank(pool: list[Norm], true: list[Norm]) -> float | None:
    """Expected 1-based rank of the first true finding under random tie-breaking."""
    if not true:
        return None
    best = min(n.rank for n in true)
    true_ids = {id(n) for n in true}
    better = sum(1 for n in pool if n.rank < best and id(n) not in true_ids)
    tied_false = sum(1 for n in pool if n.rank == best and id(n) not in true_ids)
    tied_true = sum(1 for n in true if n.rank == best)
    return 1 + better + tied_false / (tied_true + 1)


def key(n: Norm) -> tuple:
    return (n.rule, n.file, LINE_SUFFIX.sub("", n.function or ""))


@dataclass
class Result:
    tool: str
    ran: bool = False
    error: str | None = None
    rule_hit: bool = False
    class_hit: bool = False
    one_hop: bool = False
    any_hit: bool = False         # any defect finding of any class on the ground truth
    fix: str | None = None        # removed | still present | None (not detected or fixed run missing)
    rank: float | None = None
    rule_rank: float | None = None
    pool: int = 0
    hits: list[str] = field(default_factory=list)
    noise: dict[str, float] = field(default_factory=dict)   # class -> defect findings per kLOC, fixed


def load(tool: str, which: str, case: dict, snapshot: str, root: Path) -> list[Norm] | None:
    path = run_dir(tool, which) / case["id"] / f"{snapshot}.sarif.json.gz"
    if not path.exists():
        return None
    return from_sarif(read_json(path), tool, root=str(root))


def score_case(case: dict, which: str, corpus: Path, records: dict, tool: str) -> Result:
    res = Result(tool)
    rec = records[tool].get((case["id"], "vuln"))
    if not rec or rec.get("status") != "ok":
        res.error = (rec or {}).get("error", "not run")
        return res
    graph_v = run_dir("codegraph", which) / case["id"] / "vuln.graph.json.gz"
    graph_f = run_dir("codegraph", which) / case["id"] / "fixed.graph.json.gz"
    if not graph_v.exists():
        res.error = "no codegraph graph dump"
        return res
    fv = Functions(read_json(graph_v))
    root_v = (corpus / case["id"] / "vuln" / case["member"]).resolve()
    vuln = load(tool, which, case, "vuln", root_v) or []
    fv.locate(vuln)
    res.ran = True
    truth = truth_of(case)
    gran = case.get("granularity", "function")
    expected = set(case.get("expected_rules") or [])
    classes = {CODEGRAPH[r] for r in expected if r in CODEGRAPH}
    on = [n for n in vuln if n.defect and lands(n, truth, gran)]
    res.any_hit = bool(on)
    class_true = [n for n in on if n.cls in classes]
    rule_true = [n for n in on if n.rule in expected] if tool == "codegraph" else []
    res.class_hit, res.rule_hit = bool(class_true), bool(rule_true)
    pool = [n for n in vuln if n.defect and n.cls in classes]
    res.pool = len(pool)
    res.rank = expected_rank(pool, class_true)
    res.rule_rank = expected_rank(pool, rule_true) if tool == "codegraph" else None
    neighbours = set().union(*(fv.neighbours.get(q, set()) for q in truth_functions(truth, fv))) if truth else set()
    res.one_hop = any(n.function in neighbours for n in pool if n not in class_true)
    detecting = rule_true or class_true
    res.hits = sorted({f"{n.rule} {n.file}:{n.line}" for n in detecting})[:5]

    frec = records[tool].get((case["id"], "fixed"))
    if frec and frec.get("status") == "ok" and graph_f.exists():
        ff = Functions(read_json(graph_f))
        root_f = (corpus / case["id"] / "fixed" / case["member"]).resolve()
        fixed = load(tool, which, case, "fixed", root_f) or []
        ff.locate(fixed)
        if detecting:
            still = {key(n) for n in fixed} & {key(n) for n in detecting}
            res.fix = "still present" if still else "removed"
        lines = (records["codegraph"].get((case["id"], "fixed")) or {}).get("rust_lines") or 0
        if lines:
            counts = Counter(n.cls for n in fixed if n.defect)
            res.noise = {c: counts.get(c, 0) * 1000 / lines for c in CLASSES}
            res.noise["all"] = sum(counts.values()) * 1000 / lines
    return res


# -- tables ------------------------------------------------------------------------------------------
def pct(a: int, b: int) -> str:
    return f"{a}/{b} ({100 * a / b:.0f} %)" if b else "0/0"


def mrr(results: list[Result], attr: str = "rank") -> float:
    return sum(1 / getattr(r, attr) for r in results if getattr(r, attr)) / len(results) if results else 0.0


def top(results: list[Result], k: int, attr: str = "rank") -> int:
    return sum(1 for r in results if getattr(r, attr) is not None and getattr(r, attr) <= k)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--set", choices=sorted(SETS), default="rustxec")
    args = ap.parse_args()
    cfg = SETS[args.set]
    data = yaml.safe_load(cfg["cases"].read_text())
    all_cases = data["cases"]
    meta = {r["id"]: r for r in csv.DictReader(cfg["metadata"].open())} if cfg["metadata"].exists() else {}
    records = {t: last_records(run_dir(t, args.set)) for t in TOOLS}
    tools = [t for t in TOOLS if records[t]]
    scored: dict[str, dict[str, Result]] = {}
    for case in all_cases:
        if case.get("excluded"):
            continue
        scored[case["id"]] = {t: score_case(case, args.set, cfg["corpus"], records, t) for t in tools}

    anchors = ANCHORS if args.set == "rustxec" else set()
    in_scope = [c for c in all_cases if c.get("expected_rules") and not c.get("excluded")]
    n_all = len(all_cases)
    lines: list[str] = []
    w = lines.append
    w(f"# {args.set}: scores\n")
    w(f"Generated by `eval/rustxec/score.py --set {args.set}`. Cases: {n_all}; excluded: "
      f"{sum(1 for c in all_cases if c.get('excluded'))}; in scope (non-empty frozen `expected_rules`): "
      f"{len(in_scope)}" + (f"; of those {sum(1 for c in in_scope if c['id'] in anchors)} are anchor cases "
                             "(section 7.6) seen while rules were tuned" if anchors else "") + ".\n")
    pins = next((r.get("versions") for r in records["codegraph"].values() if r.get("versions")), {})
    modes = Counter(r.get("mode") for r in records["codegraph"].values() if r.get("status") == "ok")
    w(f"codegraph pins: `{json.dumps(pins)}`. Snapshot runs by mode: {dict(modes)}; failed runs: "
      f"{sum(1 for r in records['codegraph'].values() if r.get('status') != 'ok')}.\n")
    for t in tools[1:]:
        p = next((r.get("versions") for r in records[t].values() if r.get("versions")), {})
        ok = sum(1 for r in records[t].values() if r.get("status") == "ok")
        w(f"{t}: {ok} of {len(records[t])} snapshot runs ok; versions `{json.dumps(p)[:300]}`.\n")

    # coverage over every case
    w("\n## Coverage (all cases)\n")
    w("| Class | Cases | Excluded | In scope | No rule applies | codegraph rule match | codegraph class match |")
    w("|---|---|---|---|---|---|---|")
    for cls in [*CLASSES, "all"]:
        cs = [c for c in all_cases if cls == "all" or c["class"] == cls]
        if not cs:
            continue
        ex = sum(1 for c in cs if c.get("excluded"))
        ins = [c for c in cs if c.get("expected_rules") and not c.get("excluded")]
        none = sum(1 for c in cs if not c.get("expected_rules") and not c.get("excluded"))
        rh = sum(1 for c in ins if scored[c["id"]]["codegraph"].rule_hit) if "codegraph" in tools else 0
        ch = sum(1 for c in ins if scored[c["id"]]["codegraph"].class_hit) if "codegraph" in tools else 0
        w(f"| {cls} | {len(cs)} | {ex} | {len(ins)} | {none} | {rh}/{len(ins)} in scope, {rh}/{len(cs)} of all "
          f"| {ch}/{len(ins)} in scope, {ch}/{len(cs)} of all |")
    if meta:
        w("\nBy RustSec category (a case can have several):\n")
        w("| RustSec category | Cases | In scope | codegraph rule match |")
        w("|---|---|---|---|")
        cat = defaultdict(list)
        for c in all_cases:
            for name in re.findall(r"[a-z][a-z-]+", meta.get(c["id"], {}).get("categories", "")) or ["(none)"]:
                cat[name].append(c)
        for name, cs in sorted(cat.items(), key=lambda kv: -len(kv[1])):
            ins = [c for c in cs if c.get("expected_rules") and not c.get("excluded")]
            rh = sum(1 for c in ins if "codegraph" in tools and scored[c["id"]]["codegraph"].rule_hit)
            w(f"| {name} | {len(cs)} | {len(ins)} | {rh}/{len(ins)} |")

    def block(title: str, cases: list[dict]) -> None:
        w(f"\n## {title}\n")
        w(f"{len(cases)} in-scope cases; {n_all} cases in all. Detection over the in-scope cases (and over all "
          "cases in brackets).\n")
        if "codegraph" in tools:
            w("### codegraph\n")
            w("| Class | In scope | Rule match | Class match | One hop only | Removed on fix | Still present | "
              "MRR (rule) | Top-5 | Top-10 |")
            w("|---|---|---|---|---|---|---|---|---|---|")
            for cls in [*CLASSES, "all"]:
                cs = [c for c in cases if cls == "all" or c["class"] == cls]
                if not cs:
                    continue
                rs = [scored[c["id"]]["codegraph"] for c in cs]
                total = sum(1 for c in all_cases if cls == "all" or c["class"] == cls)
                rule = sum(r.rule_hit for r in rs)
                cl = sum(r.class_hit for r in rs)
                hop = sum(r.one_hop and not r.class_hit for r in rs)
                w(f"| {cls} | {len(cs)} | {pct(rule, len(cs))} [{rule}/{total}] | {pct(cl, len(cs))} [{cl}/{total}] | "
                  f"{hop} | {sum(r.fix == 'removed' for r in rs)} | {sum(r.fix == 'still present' for r in rs)} | "
                  f"{mrr(rs, 'rule_rank'):.2f} | {top(rs, 5, 'rule_rank')} | {top(rs, 10, 'rule_rank')} |")
            w("\nPer expected rule:\n")
            w("| Expected rule | Cases | Rule match |")
            w("|---|---|---|")
            per = defaultdict(list)
            for c in cases:
                for r in c["expected_rules"]:
                    per[r].append(scored[c["id"]]["codegraph"].rule_hit)
            for r, hits in sorted(per.items(), key=lambda kv: -len(kv[1])):
                w(f"| `{r}` | {len(hits)} | {sum(hits)} |")
        if len(tools) > 1:
            w("\n### Tools compared (class match)\n")
            w("| Tool | Ran | Class match | One hop only | Removed on fix | MRR | Top-5 | Top-10 | Only this tool |")
            w("|---|---|---|---|---|---|---|---|---|")
            hit = {t: {c["id"] for c in cases if scored[c["id"]][t].class_hit} for t in tools}
            for t in tools:
                rs = [scored[c["id"]][t] for c in cases]
                ran = sum(r.ran for r in rs)
                only = hit[t] - set().union(*(hit[o] for o in tools if o != t))
                w(f"| {t} | {ran}/{len(rs)} | {pct(len(hit[t]), len(rs))} | "
                  f"{sum(r.one_hop and not r.class_hit for r in rs)} | {sum(r.fix == 'removed' for r in rs)} | "
                  f"{mrr(rs):.2f} | {top(rs, 5)} | {top(rs, 10)} | {', '.join(sorted(only)) or '-'} |")
            union = set().union(*hit.values())
            w(f"\nUnion of all tools: {pct(len(union), len(cases))}.\n")

    block("Detection, fix-awareness and rank: all in-scope cases", in_scope)
    if anchors:
        block("The same without the anchor cases (unseen subset)", [c for c in in_scope if c["id"] not in anchors])

    # cases that share one fix (the supplement): count each fix once as well
    links = {c["id"]: set((c.get("shared_fix_with") or "").split()) for c in in_scope}
    if any(links.values()) and "codegraph" in tools:
        group: dict[str, str] = {}
        for cid in links:
            seen, todo = set(), [cid]
            while todo:
                x = todo.pop()
                if x not in seen:
                    seen.add(x)
                    todo.extend(links.get(x, ()))
            group[cid] = min(seen)
        fixes = defaultdict(list)
        for c in in_scope:
            fixes[group[c["id"]]].append(scored[c["id"]]["codegraph"])
        w(f"\nCounted per distinct fix ({len(fixes)} fixes behind the {len(in_scope)} in-scope cases; a fix counts as "
          f"detected when any of its cases is): codegraph rule match "
          f"{pct(sum(any(r.rule_hit for r in rs) for rs in fixes.values()), len(fixes))}, class match "
          f"{pct(sum(any(r.class_hit for r in rs) for rs in fixes.values()), len(fixes))}.\n")

    # noise
    w("\n## Noise: defect findings per kLOC on the fixed snapshot (median over cases, then pooled)\n")
    w("| Tool | " + " | ".join(CLASSES) + " | All |")
    w("|---|" + "---|" * (len(CLASSES) + 1))
    for t in tools:
        row = []
        for cls in [*CLASSES, "all"]:
            vals = [scored[cid][t].noise.get(cls) for cid in scored if scored[cid][t].noise]
            vals = [v for v in vals if v is not None]
            row.append(f"{statistics.median(vals):.2f}" if vals else "-")
        w(f"| {t} | " + " | ".join(row) + " |")

    # exploratory: any defect finding on the blamed code, all cases
    w("\n## Any defect finding on the ground truth, all cases (exploratory, not detection)\n")
    w("Whether any security finding of any class lands on the blamed code, including the cases where no rule "
      "was expected. This is not a detection claim: the finding need not be about the vulnerability.\n")
    w("| Tool | " + " | ".join(CLASSES) + " | All |")
    w("|---|" + "---|" * (len(CLASSES) + 1))
    for t in tools:
        row = []
        for cls in [*CLASSES, "all"]:
            cs = [cid for cid, c in ((c["id"], c) for c in all_cases if not c.get("excluded"))
                  if cls == "all" or c["class"] == cls]
            row.append(f"{sum(scored[cid][t].any_hit for cid in cs)}/{len(cs)}")
        w(f"| {t} | " + " | ".join(row) + " |")

    # per case
    w("\n## In-scope cases\n")
    head = "| Case | Class | Expected | codegraph | Fix | Rank | Pool |" + "".join(f" {t} |" for t in tools[1:])
    w(head)
    w("|" + "---|" * (head.count("|") - 1))
    for c in in_scope:
        r = scored[c["id"]].get("codegraph") if "codegraph" in tools else None
        status = "-" if r is None else ("not run" if not r.ran else "rule" if r.rule_hit else "class" if r.class_hit
                                        else "one hop" if r.one_hop else "missed")
        mark = " (anchor)" if c["id"] in anchors else ""
        others = "".join(
            f" {'class' if scored[c['id']][t].class_hit else 'one hop' if scored[c['id']][t].one_hop else ('missed' if scored[c['id']][t].ran else 'not run')} |"
            for t in tools[1:])
        w(f"| {c['id']}{mark} | {c['class']} | {', '.join(c['expected_rules'])} | {status} | "
          f"{(r.fix or '-') if r else '-'} | {f'{r.rule_rank:.1f}' if r and r.rule_rank else '-'} | "
          f"{r.pool if r else '-'} |{others}")

    # what no rule covers, from the frozen reasons (the limitations list of the plan's deliverables)
    w("\n## Cases no rule covers\n")
    w("The frozen `expected_reason` of every case with an empty `expected_rules`, grouped by the kind of gap. "
      "A case is counted under the first group whose keywords its reason contains.\n")
    gaps = [("concurrency: races, thread affinity", ("race", "thread", "atomic")),
            ("lifetime, variance or aliasing unsoundness (no syntactic pattern)",
             ("lifetime", "variance", "alias", "'static", "outlive", "toctou", "dangling")),
            ("cryptographic logic (nonce, signature, entropy, digest, constraint)",
             ("nonce", "signature", "entropy", "digest", "r1cs", "rng")),
            ("non-termination or exhaustion without a listed allocation sink",
             ("infinite loop", "exhaustion", "leak", "starvation", "allocation")),
            ("panic or arithmetic form outside P1-P3 (assert!, literal index, `as` cast)",
             ("assert", "literal", "cast")),
            ("unsafe operation outside the U3 list (raw deref, offset, CStr, FFI call)",
             ("deref", "offset", "cstr", "ffi", "as_ptr", "pointer")),
            ("logic: protocol, state, sanitizer, validation, compiler", ("logic", "sanitiz", "escap", "protocol",
                                                                        "smuggling", "authoriz", "validation",
                                                                        "consistency", "miscompil", "isolation",
                                                                        "type-definition"))]
    grouped: dict[str, list[dict]] = defaultdict(list)
    for c in all_cases:
        if c.get("excluded") or c.get("expected_rules"):
            continue
        reason = (c.get("expected_reason") or "").lower()
        name = next((g for g, keys in gaps if any(k in reason for k in keys)), "other")
        grouped[name].append(c)
    w("| Gap | Cases | U | P | T | C |")
    w("|---|---|---|---|---|---|")
    for name, cs in sorted(grouped.items(), key=lambda kv: -len(kv[1])):
        k = Counter(c["class"] for c in cs)
        w(f"| {name} | {len(cs)} | {k.get('U', 0)} | {k.get('P', 0)} | {k.get('T', 0)} | {k.get('C', 0)} |")
    w("\n<details><summary>Every case, with its frozen reason</summary>\n")
    w("| Case | Class | Reason |")
    w("|---|---|---|")
    for name, cs in sorted(grouped.items(), key=lambda kv: -len(kv[1])):
        for c in cs:
            w(f"| {c['id']} | {c['class']} | {(c.get('expected_reason') or '').replace('|', '/')} |")
    w("\n</details>\n")

    out = cfg["out"]
    out.mkdir(parents=True, exist_ok=True)
    (out / "scores.md").write_text("\n".join(lines) + "\n")
    (out / "scores.json").write_text(json.dumps(
        {cid: {t: vars(r) for t, r in rs.items()} for cid, rs in scored.items()}, indent=1, default=str))
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
