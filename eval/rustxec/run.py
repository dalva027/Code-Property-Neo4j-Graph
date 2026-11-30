"""RustXec step 3, run (docs/build-plan.md sections 7.4 and 7.5): scan the affected workspace member
of each case's vulnerable and fixed snapshot into a throwaway project, run every analyzer, and keep
what scoring and the scalability tables need. Nothing from a snapshot is built or executed; the
extractor resolves names with rust-analyzer and downloads dependency sources only.

Per snapshot, under the output directory (default eval/corpus/runs/rustxec/, gitignored):

    <id>/<snapshot>.sarif.json.gz   the SARIF export of GET /projects/{id}/findings.sarif
    <id>/<snapshot>.graph.json.gz   every Function (qualified name, file, span, entry distance, test
                                    flag) and every CALLS and REFERENCES edge between functions, for
                                    the one-hop detection of section 7.5 and the networkx baseline
    runs.jsonl                      one line per run: mode, timings per stage and per rule, node and
                                    edge counts, lines of Rust, findings per rule, versions, errors

The case list comes from the frozen cases.yaml; excluded cases are skipped. A run that finished
is not repeated unless --force is given, so the script can be stopped and restarted. A failed run
is recorded with its error and the script goes on with the next snapshot.

    cd backend && CODEGRAPH_EXTRACTOR=$PWD/../scripts/codegraph-extract-docker \\
        ADVISORY_DB_PATH=$PWD/.advisory-db ADVISORY_DB_OFFLINE=true \\
        .venv/bin/python ../eval/rustxec/run.py [--snapshot vuln|fixed|both] [--force] [case id ...]
"""
import argparse
import asyncio
import gzip
import json
import logging
import subprocess
import sys
import time
import traceback
from datetime import UTC, datetime
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app import __version__
from app.analyzers import REGISTRY
from app.config import settings
from app.db import neo4j
from app.graph import facts
from app.graph.builder import GraphBuilder
from app.graph.deps import scan_dependencies
from app.graph.repository import GraphRepository
from app.rules import load_catalogue
from app.services.sarif import sarif_log

HERE = Path(__file__).resolve().parent
DEFAULT_CASES = HERE / "cases.yaml"
DEFAULT_CORPUS = ROOT / "eval" / "corpus" / "rustxec"
DEFAULT_OUT = ROOT / "eval" / "corpus" / "runs" / "rustxec"
SNAPSHOTS = ("vuln", "fixed")

GRAPH_COUNTS = """
MATCH (n {project_id: $pid}) WITH labels(n) AS ls, count(*) AS n
RETURN ls[0] AS label, n ORDER BY label
"""
EDGE_COUNTS = """
MATCH (a {project_id: $pid})-[r]->() RETURN type(r) AS type, count(*) AS n ORDER BY type
"""
FUNCTIONS = """
MATCH (f:Function {project_id: $pid})
RETURN f.qualified_name AS qname, f.file AS file, f.line_start AS start, f.line_end AS end,
       f.entry_kind AS entry, f.entry_distance AS distance, coalesce(f.in_test, false) AS in_test
"""
CALLS = """
MATCH (a:Function {project_id: $pid})-[:CALLS]->(b:Function {project_id: $pid})
RETURN DISTINCT a.qualified_name AS caller, b.qualified_name AS callee
"""
# Functions passed as values; the reachability pass follows these as well as CALLS.
REFERENCES = """
MATCH (a:Function {project_id: $pid})-[:REFERENCES]->(b:Function {project_id: $pid})
RETURN DISTINCT a.qualified_name AS source, b.qualified_name AS target
"""
RUST_FILES = "MATCH (f:File {project_id: $pid, language: 'rust'}) RETURN f.file AS path"


def versions() -> dict:
    """What a result depends on, recorded with every run (section 7.5, protocol)."""
    catalogue = load_catalogue()
    out = {"codegraph": __version__, "catalogue": catalogue.version, "catalogue_digest": catalogue.digest,
           "extractor": None, "advisory_db": None, "rustxec_index": "83a893b"}
    exe = facts.extractor_path() if facts.enabled() else None
    if exe:
        try:
            out["extractor"] = subprocess.run([exe, "--version"], capture_output=True, text=True,
                                              timeout=120, check=False).stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            pass
    db = Path(settings.advisory_db_path)
    if (db / ".git").exists():
        out["advisory_db"] = subprocess.run(["git", "-C", str(db), "rev-parse", "--short=8", "HEAD"],
                                            capture_output=True, text=True, check=False).stdout.strip() or None
    return out


def rust_lines(root: Path, paths: list[str]) -> int:
    """Non-blank lines of the Rust files the scan ingested, the kLOC denominator of section 7.5."""
    total = 0
    for rel in paths:
        try:
            with open(root / rel, encoding="utf-8", errors="replace") as fh:
                total += sum(1 for line in fh if line.strip())
        except OSError:
            continue
    return total


def write_gz(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    with gzip.open(tmp, "wt", encoding="utf-8") as fh:
        json.dump(data, fh, separators=(",", ":"))
    tmp.replace(path)


async def run_snapshot(case: dict, snapshot: str, corpus: Path, out: Path, repo: GraphRepository,
                       pins: dict) -> dict:
    root = (corpus / case["id"] / snapshot / case["member"]).resolve()
    record: dict = {"id": case["id"], "snapshot": snapshot, "member": case["member"], "class": case["class"],
                    "started": datetime.now(UTC).isoformat(timespec="seconds"), "versions": pins}
    if not root.is_dir():
        return {**record, "status": "missing", "error": f"no snapshot at {root}"}
    project = await repo.create_project(f"rustxec:{case['id']}:{snapshot}", root.as_posix())
    timings: dict[str, float] = {}
    clock = time.perf_counter

    def lap(name: str, since: float) -> float:
        now = clock()
        timings[name] = round(now - since, 3)
        return now

    try:
        builder = GraphBuilder()
        t = clock()
        files = await asyncio.to_thread(builder._parse_tree, root)
        t = lap("parse", t)
        code = await asyncio.to_thread(facts.load_code_facts, root, files, builder.matcher, builder.ignored_dirs)
        builder.code_facts = code
        t = lap("extract", t)
        graph = await asyncio.to_thread(builder._assemble, files, project.id)
        t = lap("assemble", t)
        deps = await asyncio.to_thread(scan_dependencies, root, project.id, graph)
        t = lap("dependencies", t)
        await repo.replace_graph(project.id, graph)
        await repo.replace_dependencies(project.id, deps)
        t = lap("store", t)
        reachable = await repo.mark_reachability(project.id)
        await repo.aggregate_crate_metrics(project.id)
        await repo.set_scan_notes(project.id, [*deps.warnings, *builder.warnings, *(code.warnings if code else [])],
                                  deps.advisory_db_commit)
        await repo.mark_scan_finished(project.id)
        lap("reachability", t)

        # The analysis, timed per rule. Rules share memoized queries (entry reachability, taint
        # sources, dependency triage) as they do in the API, so the first rule that needs one pays
        # for it.
        rule_times: dict[str, float] = {}
        findings = []
        languages = await repo.project_languages(project.id)
        repo.memo.clear()
        t_all = clock()
        try:
            for analyzer in REGISTRY:
                if not analyzer.applies_to(languages):
                    continue
                t = clock()
                findings.extend(await analyzer.run(repo, project.id))
                rule_times[analyzer.rule] = round(clock() - t, 3)
        finally:
            repo.memo.clear()
        timings["analysis"] = round(clock() - t_all, 3)
        t = clock()
        await repo.replace_findings(project.id, findings)
        stored = await repo.list_findings(project.id)
        project = await repo.get_project(project.id) or project
        log = await sarif_log(repo, project, stored)
        lap("sarif", t)

        counts = {r["label"]: r["n"] for r in await repo.query(GRAPH_COUNTS, pid=project.id)}
        edges = {r["type"]: r["n"] for r in await repo.query(EDGE_COUNTS, pid=project.id)}
        functions = await repo.query(FUNCTIONS, pid=project.id)
        calls = await repo.query(CALLS, pid=project.id)
        references = await repo.query(REFERENCES, pid=project.id)
        rust_files = [r["path"] for r in await repo.query(RUST_FILES, pid=project.id)]
        write_gz(out / case["id"] / f"{snapshot}.sarif.json.gz", log)
        write_gz(out / case["id"] / f"{snapshot}.graph.json.gz", {"functions": functions, "calls": calls,
                                                                       "references": references})

        by_rule: dict[str, int] = {}
        for f in stored:
            by_rule[f.rule] = by_rule.get(f.rule, 0) + 1
        mode = "extractor" if code is not None and code.analyzed > 0 else "tree-sitter"
        return {
            **record, "status": "ok", "mode": mode, "timings": timings, "rule_times": rule_times,
            "code_facts": None if code is None else {
                k: getattr(code, k) for k in ("functions", "analyzed", "sites", "resolved_sites", "macro_sites",
                                              "vars", "flows")},
            "warnings": [*(code.warnings if code else []), *builder.warnings][:20],
            "files": len(files), "rust_files": len(rust_files), "rust_lines": rust_lines(root, rust_files),
            "nodes": counts, "edges": edges, "functions": len(functions), "calls": len(calls),
            "reachable": reachable, "findings": len(stored), "by_rule": by_rule,
        }
    except Exception as exc:  # noqa: BLE001 - recorded, and the run goes on with the next snapshot
        return {**record, "status": "error", "timings": timings, "error": f"{type(exc).__name__}: {exc}",
                "trace": traceback.format_exc(limit=4)}
    finally:
        await repo.delete_project(project.id)


def done(out: Path) -> set[tuple[str, str]]:
    index = out / "runs.jsonl"
    if not index.exists():
        return set()
    finished = set()
    for line in index.read_text().splitlines():
        if line.strip():
            r = json.loads(line)
            if r.get("status") == "ok":
                finished.add((r["id"], r["snapshot"]))
    return finished


async def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("ids", nargs="*", help="case ids (default: every case that is not excluded)")
    ap.add_argument("--cases", type=Path, default=DEFAULT_CASES)
    ap.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    ap.add_argument("--snapshot", choices=["vuln", "fixed", "both"], default="both")
    ap.add_argument("--force", action="store_true", help="rerun snapshots that already have a result")
    ap.add_argument("--smallest-first", action="store_true", help="order the cases by member size")
    args = ap.parse_args()
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")

    cases = [c for c in yaml.safe_load(args.cases.read_text())["cases"] if not c.get("excluded")]
    if args.ids:
        cases = [c for c in cases if c["id"] in args.ids]
    if args.smallest_first:
        def size(c: dict) -> int:
            root = args.corpus / c["id"] / "vuln" / c["member"]
            return sum(p.stat().st_size for p in root.rglob("*.rs") if "target" not in p.parts) if root.is_dir() else 0
        cases.sort(key=size)
    snapshots = SNAPSHOTS if args.snapshot == "both" else (args.snapshot,)
    finished = set() if args.force else done(args.out)
    todo = [(c, s) for c in cases for s in snapshots if (c["id"], s) not in finished]
    print(f"{len(todo)} snapshot(s) to run, {len(finished)} already done", flush=True)

    await neo4j.connect()
    await neo4j.apply_schema()
    repo = GraphRepository()
    pins = versions()
    print(f"versions: {pins}", flush=True)
    args.out.mkdir(parents=True, exist_ok=True)
    failures = 0
    try:
        for n, (case, snapshot) in enumerate(todo, 1):
            t = time.perf_counter()
            record = await run_snapshot(case, snapshot, args.corpus, args.out, repo, pins)
            record["wall"] = round(time.perf_counter() - t, 1)
            with open(args.out / "runs.jsonl", "a") as fh:  # noqa: ASYNC230 - one line per run
                fh.write(json.dumps(record) + "\n")
            failures += record["status"] != "ok"
            summary = (f"{record.get('mode')} {record.get('rust_lines')} lines, {record.get('findings')} findings"
                       if record["status"] == "ok" else record.get("error", ""))
            print(f"[{n}/{len(todo)}] {case['id']} {snapshot:5} {record['status']:7} {record['wall']:7.1f}s  {summary}",
                  flush=True)
    finally:
        await neo4j.close()
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
