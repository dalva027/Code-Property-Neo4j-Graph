"""RQ2, the comparisons that are not detection on RustXec ground truth (that is eval/rustxec/score.py):

- clippy: how many of clippy's panic, index and unsafe-block sites codegraph's reachability filter
  drops (sites in test code or in functions no entry point reaches within the bound), per lint
  group, over the vulnerable RustXec snapshots that clippy could check;
- the D2 split: of the vulnerable-dependency alerts (cargo-audit's view), how many codegraph's
  triage calls reachable, used, or unused, over the RustXec snapshots (from the codegraph run
  records) and the three crates of Phase 1 (eval/corpus/deps, via eval/deps_parity.py);
- cargo-geiger: unsafe function, impl and trait counts per package against codegraph's, on the
  vulnerable snapshots of the U cases geiger could build.

    cd backend && CODE_FACTS=off .venv/bin/python ../eval/rq2.py     # eval/results/rq2.md

The geiger part rescans each snapshot in tree-sitter mode (unsafe counts are syntactic), so it
needs Neo4j but not the extractor.
"""
import asyncio
import os
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "eval"))
sys.path.insert(0, str(ROOT / "backend"))

from sarif_norm import Functions, from_sarif, read_json
from tools.common import cases_from, records

RUNS = ROOT / "eval" / "corpus" / "runs"
CORPUS = ROOT / "eval" / "corpus" / "rustxec"
CASES = ROOT / "eval" / "rustxec" / "cases.yaml"
OUT = ROOT / "eval" / "results" / "rq2.md"
GROUPS = {
    "P1 panics (unwrap_used, expect_used, panic, unreachable, todo, unimplemented)":
        {"clippy::unwrap_used", "clippy::expect_used", "clippy::panic", "clippy::unreachable", "clippy::todo",
         "clippy::unimplemented"},
    "P2 indexing (indexing_slicing)": {"clippy::indexing_slicing"},
    "P3 arithmetic (arithmetic_side_effects)": {"clippy::arithmetic_side_effects"},
    "U2 undocumented unsafe (undocumented_unsafe_blocks)": {"clippy::undocumented_unsafe_blocks"},
}
TRIAGE = ("vulnerable-api-reachable", "vulnerable-crate-used", "vulnerable-dependency-unused")


def clippy_filter(lines: list[str]) -> None:
    w = lines.append
    recs = records(RUNS / "clippy")
    cases = {c["id"]: c for c in cases_from(CASES)}
    total = {kind: defaultdict(Counter) for kind in ("library", "binary")}
    crates = Counter()
    for (cid, snap), rec in recs.items():
        if snap != "vuln" or rec.get("status") != "ok" or cid not in cases:
            continue
        graph = RUNS / "rustxec" / cid / "vuln.graph.json.gz"
        sarif = RUNS / "clippy" / cid / "vuln.sarif.json.gz"
        if not graph.exists() or not sarif.exists():
            continue
        dump = read_json(graph)
        kind = "library" if any(f.get("entry") == "pub_api" for f in dump["functions"]) else "binary"
        crates[kind] += 1
        fns = Functions(dump)
        root = (CORPUS / cid / "vuln" / cases[cid]["member"]).resolve()
        found = from_sarif(read_json(sarif), "clippy", root=str(root))
        fns.locate(found)
        for n in found:
            for group, lints in GROUPS.items():
                if n.rule not in lints:
                    continue
                c = total[kind][group]
                c["sites"] += 1
                info = fns.info.get(n.function or "")
                if info is None:
                    c["unattributable"] += 1
                elif info.get("in_test"):
                    c["in test code"] += 1
                elif info.get("distance") is None:
                    c["unreachable"] += 1
                else:
                    c["kept"] += 1
    w("## clippy sites and the reachability filter\n")
    w(f"Over the vulnerable snapshots of {sum(crates.values())} RustXec cases that clippy checked without error "
      f"({crates['library']} library crates, {crates['binary']} binary-only crates). Each clippy site is put in "
      "its innermost function in codegraph's graph of the same snapshot. Sites that belong to no function are "
      "unattributable: clippy reports a site inside a `macro_rules!` body at the macro definition, and a few lints "
      "fire on items, not code. clippy checks neither tests nor `#[cfg(test)]` code without `--all-targets`, so "
      "no site is in test code. The filter drops a site when no entry point (main, handler, FFI export, or a "
      "library's public API) reaches its function within 10 calls.\n")
    w("| Crates | Lint group | clippy sites | Unattributable | Attributable | Unreachable (dropped) | Dropped share |")
    w("|---|---|---|---|---|---|---|")
    for kind in ("library", "binary"):
        for group in GROUPS:
            c = total[kind][group]
            att = c["sites"] - c["unattributable"]
            share = f"{100 * c['unreachable'] / att:.1f} %" if att else "-"
            w(f"| {kind} ({crates[kind]}) | {group} | {c['sites']:,} | {c['unattributable']:,} | {att:,} | "
              f"{c['unreachable']:,} | {share} |")
    w("")


def d2_split(lines: list[str]) -> None:
    w = lines.append
    recs = records(RUNS / "rustxec")
    split = Counter()
    projects = []
    for (cid, snap), rec in sorted(recs.items()):
        if snap != "vuln" or rec.get("status") != "ok" or not (rec.get("by_rule") or {}).get("vulnerable-dependency"):
            continue
        projects.append(cid)
        log = read_json(RUNS / "rustxec" / cid / "vuln.sarif.json.gz")
        for r in log["runs"][0]["results"]:
            rule, conf = r["ruleId"], (r.get("properties") or {}).get("confidence")
            if rule == "vulnerable-dependency":
                split["d1"] += 1
            elif rule in TRIAGE:
                how = "direct" if rule != "vulnerable-crate-used" or conf != "low" else "through a dependency"
                split[(rule, how)] += 1
    w("## D2: which vulnerable-dependency alerts matter\n")
    w("`vulnerable-dependency` (D1) reports what cargo-audit reports: every lockfile crate version an advisory "
      "affects (parity with cargo-audit 0.22.2 was established in Phase 1 and is re-checked below). D2 triages each "
      "into `vulnerable-api-reachable` (an affected function is called), `vulnerable-crate-used` (the crate is "
      "called directly, medium confidence, or only reached through a dependency the code calls, low confidence), "
      "or `vulnerable-dependency-unused` (nothing leads to it).\n")
    d1 = split["d1"]
    w(f"RustXec vulnerable snapshots with a Cargo.lock that names a vulnerable crate version: {len(projects)} "
      f"({', '.join(projects)}); most RustXec projects are libraries without a lockfile. Alerts: {d1}.\n")
    if d1:
        w("| Triage | Alerts | Share of D1 |")
        w("|---|---|---|")
        for key in [("vulnerable-api-reachable", "direct"), ("vulnerable-crate-used", "direct"),
                    ("vulnerable-crate-used", "through a dependency"), ("vulnerable-dependency-unused", "direct")]:
            label = f"`{key[0]}`" + (" (through a dependency)" if key[1] != "direct" else
                                     " (called directly)" if key[0] == "vulnerable-crate-used" else "")
            w(f"| {label} | {split[key]} | {100 * split[key] / d1:.0f} % |")
        w("")
    parity = ROOT / "eval" / "results" / "deps-parity.txt"
    if parity.exists():
        w("Phase 1 crates (`eval/deps_parity.py`, re-run with the current rules):\n")
        w("```")
        w(parity.read_text().strip())
        w("```\n")


async def geiger(lines: list[str]) -> None:
    from app.db import neo4j  # noqa: I001, RUF100 - import order differs between ruff run from the root and from backend/
    from app.graph.repository import GraphRepository
    from geiger_compare import codegraph_counts, geiger_counts

    w = lines.append
    recs = records(RUNS / "geiger")
    cases = {c["id"]: c for c in cases_from(CASES)}
    rows = []
    await neo4j.connect()
    await neo4j.apply_schema()
    repo = GraphRepository()
    try:
        for (cid, snap), rec in sorted(recs.items()):
            if rec.get("status") != "ok" or cid not in cases:
                continue
            report = read_json(RUNS / "geiger" / cid / "vuln.json.gz")
            theirs = geiger_counts(report)
            root = CORPUS / cid / "vuln" / cases[cid]["member"]
            ours = await codegraph_counts(root, repo)
            for name, counts in ours.items():
                g = theirs.get(name) or theirs.get(name.replace("_", "-"))
                if g is None:
                    continue
                rows.append((cid, name, g.get("functions", 0) + g.get("methods", 0),
                             counts["unsafe_fns"] + counts["foreign_fns"], g.get("item_impls", 0), counts["unsafe_impls"],
                             g.get("item_traits", 0), counts["unsafe_traits"], g.get("exprs", 0), counts["unsafe_blocks"]))
    finally:
        await neo4j.close()
    w("## cargo-geiger against codegraph's unsafe counts\n")
    w(f"Vulnerable snapshots of the U cases geiger could build: {len({r[0] for r in rows})} of "
      f"{sum(1 for c in cases.values() if c['class'] == 'U')}; geiger runs failed or were not attempted for the rest "
      "(see eval/corpus/runs/geiger/runs.jsonl). geiger counts what the build compiles, used and unused; codegraph "
      "counts the source tree syntactically, so cfg-disabled code and unbuilt targets are codegraph-only.\n")
    if rows:
        same = lambda i, j: sum(1 for r in rows if r[i] == r[j])
        w("| Metric | Packages equal | Packages compared |")
        w("|---|---|---|")
        w(f"| unsafe fns (geiger functions + methods vs codegraph unsafe + foreign fns) | {same(2, 3)} | {len(rows)} |")
        w(f"| unsafe impls | {same(4, 5)} | {len(rows)} |")
        w(f"| unsafe traits | {same(6, 7)} | {len(rows)} |")
        w("\n| Case | Package | fns geiger/codegraph | impls | traits | geiger exprs / codegraph blocks |")
        w("|---|---|---|---|---|---|")
        for r in rows:
            w(f"| {r[0]} | {r[1]} | {r[2]}/{r[3]} | {r[4]}/{r[5]} | {r[6]}/{r[7]} | {r[8]}/{r[9]} |")
        w("")


def main() -> int:
    lines = ["# RQ2: comparisons beyond RustXec detection\n", "Generated by `eval/rq2.py`.\n"]
    clippy_filter(lines)
    d2_split(lines)
    if os.environ.get("CODE_FACTS", "").lower() == "off":
        asyncio.run(geiger(lines))
    else:
        lines.append("(geiger part skipped: run with CODE_FACTS=off)\n")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
