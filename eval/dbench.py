"""The D benchmark (docs/build-plan.md section 7.5): RustXec has no direct dependency cases, so for
every RustXec case whose advisory names affected functions, two tiny downstream crates are generated,
pinned to a vulnerable version of the affected crate:

    caller/    a binary whose main calls one affected function
    depends/   a binary that depends on the crate and calls nothing in it

D2 must mark the first `vulnerable-api-reachable` and the second `vulnerable-dependency-unused`;
cargo-audit flags both. Nothing is compiled: the crates are only resolved (Cargo.lock), audited and
scanned. Steps, each resumable:

    python3 eval/dbench.py generate      # pick versions from the crates.io index, write the crates
    python3 eval/dbench.py lock          # cargo generate-lockfile in Docker (network on, no build)
    python3 eval/dbench.py audit         # cargo audit --json in Docker (network off, same advisory-db)
    cd backend && CODEGRAPH_EXTRACTOR=... ADVISORY_DB_PATH=$PWD/.advisory-db ADVISORY_DB_OFFLINE=true \\
        .venv/bin/python ../eval/dbench.py scan     # codegraph scan + analysis, dependency findings
    python3 eval/dbench.py report        # eval/results/dbench.md

The vulnerable version is the newest non-yanked release on crates.io inside the first affected
function's range that no `patched` or `unaffected` range of the advisory covers. The caller calls the
first affected function whose range contains that version, by its full path with no arguments (the
crates are never compiled; rust-analyzer resolves the path regardless). Every feature of the pinned
release is enabled, so that no affected function is compiled out. Crates live under
eval/corpus/dbench/ (gitignored); the crates.io index answers are cached there.
"""
import argparse
import asyncio
import csv
import json
import re
import subprocess
import sys
import tomllib
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "eval" / "corpus" / "dbench"
ADVISORY_DB = ROOT / "backend" / ".advisory-db"
METADATA = ROOT / "eval" / "rustxec" / "metadata.csv"
OUT = ROOT / "eval" / "results" / "dbench.md"
IMAGE = "codegraph-eval-build"
ADVISORY_ID = re.compile(r"RUSTSEC-\d{4}-\d{4}")
TRIAGE = ("vulnerable-api-reachable", "vulnerable-crate-used", "vulnerable-dependency-unused")


# -- Cargo version requirements as the advisory database writes them --------------------------------
def parse_version(text: str) -> tuple:
    core, _, pre = text.strip().partition("-")
    nums = [int(x) for x in (core.split(".") + ["0", "0"])[:3]]
    # A pre-release sorts before its release; identifiers compare numerically when numeric.
    pre_key = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split(".")) if pre else None
    return (*nums, 1 if pre_key is None else 0, pre_key or ())


def satisfies(version: str, requirement: str) -> bool:
    """`requirement` is a comma-separated conjunction like ">= 0.10.39, < 0.10.72", or "*"."""
    v = parse_version(version)
    for part in (p.strip() for p in requirement.split(",")):
        if not part or part == "*":
            continue
        m = re.match(r"(>=|<=|>|<|=|\^|~)?\s*(.+)", part)
        op, bound = m.group(1) or "^", parse_version(m.group(2))
        if op == ">=" and not v >= bound or op == ">" and not v > bound or op == "<=" and not v <= bound \
                or op == "<" and not v < bound or op == "=" and v[:3] != bound[:3]:
            return False
        if op in ("^", "~"):
            major, minor = bound[0], bound[1]
            if v < bound or (op == "~" and (v[0], v[1]) != (major, minor)) or \
                    (op == "^" and (v[0] != major or (major == 0 and v[1] != minor))):
                return False
    return True


def index_versions(name: str) -> list[dict]:
    cache = CORPUS / "index-cache" / f"{name}.json"
    if cache.exists():
        return json.loads(cache.read_text())
    n = name.lower()
    path = {1: f"1/{n}", 2: f"2/{n}", 3: f"3/{n[0]}/{n}"}.get(len(n), f"{n[:2]}/{n[2:4]}/{n}")
    req = urllib.request.Request(f"https://index.crates.io/{path}", headers={"User-Agent": "codegraph-eval"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        rows = [json.loads(line) for line in resp.read().decode().splitlines() if line.strip()]
    cache.parent.mkdir(parents=True, exist_ok=True)
    kept = [{"vers": r["vers"], "yanked": r["yanked"],
             "features": sorted({*(r.get("features") or {}), *(r.get("features2") or {})})} for r in rows]
    cache.write_text(json.dumps(kept))
    return kept


def advisory(advisory_id: str) -> dict:
    path = next(ADVISORY_DB.glob(f"crates/*/{advisory_id}.md"))
    meta = tomllib.loads(re.search(r"```toml\n(.*?)```", path.read_text(), re.DOTALL).group(1))
    return meta


def generate() -> list[dict]:
    rows = [r for r in csv.DictReader(METADATA.open()) if r["affected.functions"] not in ("", "[N/A]", "N/A")]
    plan = []
    for row in rows:
        meta = advisory(row["id"])
        pkg = meta["advisory"]["package"]
        functions = (meta.get("affected") or {}).get("functions") or {}
        versions = meta.get("versions") or {}
        safe = [*versions.get("patched", []), *versions.get("unaffected", [])]
        entry = {"id": row["id"], "package": pkg}
        try:
            released = [r["vers"] for r in index_versions(pkg) if not r["yanked"]]
        except Exception as exc:  # noqa: BLE001 - recorded; the case is reported as not generated
            plan.append({**entry, "error": f"crates.io index: {exc}"})
            continue
        first_ranges = next(iter(functions.values()))
        candidates = [v for v in released if any(satisfies(v, r) for r in first_ranges)
                      and not any(satisfies(v, r) for r in safe)]
        if not candidates:
            yanked = [r["vers"] for r in index_versions(pkg) if r["yanked"]
                      and any(satisfies(r["vers"], rng) for rng in first_ranges)]
            plan.append({**entry, "error": f"every vulnerable release is yanked ({len(yanked)})" if yanked
                         else "no release is inside the affected range"})
            continue
        version = max(candidates, key=parse_version)
        # Every feature of that release, so the affected function is not cfg'd out (tokio's `sync`).
        features = next(r["features"] for r in index_versions(pkg) if r["vers"] == version)
        function = next(f for f, ranges in functions.items() if any(satisfies(version, r) for r in ranges))
        dep = pkg.replace("-", "_")
        call = "::".join([dep, *function.split("::")[1:]])
        for kind, body in (("caller", f"    {call}();\n"), ("depends", "")):
            crate = CORPUS / row["id"] / kind
            (crate / "src").mkdir(parents=True, exist_ok=True)
            (crate / "Cargo.toml").write_text(
                f'[package]\nname = "dbench-{kind}"\nversion = "0.1.0"\nedition = "2021"\npublish = false\n\n'
                f'[dependencies]\n{pkg} = {{ version = "={version}", features = {json.dumps(features)} }}\n')
            (crate / "src" / "main.rs").write_text(
                f"// D benchmark ({row['id']}): {'calls ' + function if body else 'depends on ' + pkg + ' only'}.\n"
                f"fn main() {{\n{body}}}\n")
        plan.append({**entry, "version": version, "function": function, "call": call})
        print(f"{row['id']} {pkg} ={version}  {function}", flush=True)
    (CORPUS / "plan.json").write_text(json.dumps(plan, indent=1))
    return plan


def docker(crate: Path, script: str, network: bool) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", "run", "--rm", "--memory", "1g", *([] if network else ["--network", "none"]),
         "-v", f"{ROOT}:{ROOT}", "-w", str(crate), "-v", "codegraph-cargo-registry:/usr/local/cargo/registry",
         "-v", "codegraph-cargo-audit:/opt/audit", IMAGE, "sh", "-c", script],
        capture_output=True, text=True, timeout=1800, check=False)


def lock(plan: list[dict]) -> None:
    for case in plan:
        for kind in ("caller", "depends"):
            crate = CORPUS / case["id"] / kind
            if "error" in case or (crate / "Cargo.lock").exists():
                continue
            proc = docker(crate, "cargo generate-lockfile", network=True)
            print(f"lock {case['id']} {kind}: {'ok' if proc.returncode == 0 else proc.stderr[-400:]}", flush=True)


def audit(plan: list[dict]) -> None:
    for case in plan:
        for kind in ("caller", "depends"):
            crate = CORPUS / case["id"] / kind
            if "error" in case or not (crate / "Cargo.lock").exists():
                continue
            proc = docker(crate, f"/opt/audit/bin/cargo-audit audit --db {ADVISORY_DB} --no-fetch --json", network=False)
            (crate / "audit.json").write_text(proc.stdout)
            print(f"audit {case['id']} {kind}: exit {proc.returncode}", flush=True)


async def scan(plan: list[dict]) -> None:
    sys.path.insert(0, str(ROOT / "backend"))
    from app.db import neo4j
    from app.graph.repository import GraphRepository
    from app.services.analysis import analyze_project
    from app.services.ingest import build_and_store

    await neo4j.connect()
    await neo4j.apply_schema()
    repo = GraphRepository()
    try:
        for case in plan:
            for kind in ("caller", "depends"):
                crate = CORPUS / case["id"] / kind
                if "error" in case or not (crate / "Cargo.lock").exists():
                    continue
                project = await repo.create_project(f"dbench:{case['id']}:{kind}", crate.resolve().as_posix())
                try:
                    await build_and_store(project, repo)
                    await repo.mark_scan_finished(project.id)
                    await analyze_project(project.id, repo)
                    findings = [{"rule": f.rule, "message": f.message, "confidence": f.confidence.value,
                                 "advisory": next((e for e in f.evidence if ADVISORY_ID.fullmatch(e)),
                                                  next(iter(ADVISORY_ID.findall(f.message)), None))}
                                for f in await repo.list_findings(project.id) if f.category.value == "dependency"]
                    warnings = (await repo.get_project(project.id)).warnings
                finally:
                    await repo.delete_project(project.id)
                (crate / "codegraph.json").write_text(json.dumps({"findings": findings, "warnings": warnings}, indent=1))
                print(f"scan {case['id']} {kind}: {sorted({f['rule'] for f in findings})}", flush=True)
    finally:
        await neo4j.close()


def report(plan: list[dict]) -> None:
    lines = ["# D benchmark: synthetic downstream crates (docs/build-plan.md section 7.5)\n",
             ("Generated by `eval/dbench.py report`. For each RustXec advisory that names affected functions, a "
             "`caller` crate calls one affected function from `main` and a `depends` crate only depends on the "
             "vulnerable version. Expected: cargo-audit flags both; codegraph's D2 triage marks the caller "
             "`vulnerable-api-reachable` and the other `vulnerable-dependency-unused`.\n"),
             ("| Advisory | Crate | Version | Called function | cargo-audit caller / depends | codegraph caller | "
             "codegraph depends | D1 parity |"),
             "|---|---|---|---|---|---|---|---|"]
    ok_caller = ok_depends = audited = parity = total = 0
    for case in plan:
        if "error" in case:
            lines.append(f"| {case['id']} | {case['package']} | - | - | not generated: {case['error']} | | | |")
            continue
        total += 1
        cells, triage, same = [], {}, []
        for kind in ("caller", "depends"):
            crate = CORPUS / case["id"] / kind
            try:
                rep = json.loads((crate / "audit.json").read_text())
                ids = {v["advisory"]["id"] for v in rep["vulnerabilities"]["list"]}
                cells.append("yes" if case["id"] in ids else "no")
            except (OSError, ValueError, KeyError):
                ids = None
                cells.append("-")
            try:
                ours = json.loads((crate / "codegraph.json").read_text())["findings"]
            except (OSError, ValueError):
                ours = None
            mine = sorted({f["rule"] for f in ours or [] if f["advisory"] == case["id"] and f["rule"] in TRIAGE})
            triage[kind] = mine
            d1 = {f["advisory"] for f in ours or [] if f["rule"] == "vulnerable-dependency"}
            if ids is not None and ours is not None:
                parity += d1 == ids
                same.append(d1 == ids)
        audited += cells == ["yes", "yes"]
        good_c = triage.get("caller") == ["vulnerable-api-reachable"]
        good_d = triage.get("depends") == ["vulnerable-dependency-unused"]
        ok_caller += good_c
        ok_depends += good_d
        lines.append(f"| {case['id']} | {case['package']} | {case['version']} | `{case['function']}` | "
                     f"{' / '.join(cells)} | {', '.join(triage.get('caller') or ['none'])}{'' if good_c else ' ✗'} | "
                     f"{', '.join(triage.get('depends') or ['none'])}{'' if good_d else ' ✗'} | "
                     f"{'equal' if same and all(same) else 'differs' if same else '-'} |")
    lines.append(f"\n{total} cases generated. cargo-audit flags both crates in {audited}; codegraph marks the caller "
                 f"reachable in {ok_caller} and the dependency unused in {ok_depends}; codegraph's "
                 f"`vulnerable-dependency` advisories equal cargo-audit's in {parity} of {2 * total} crates.\n")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("step", choices=["generate", "lock", "audit", "scan", "report"])
    args = ap.parse_args()
    plan = generate() if args.step == "generate" else json.loads((CORPUS / "plan.json").read_text())
    if args.step == "lock":
        lock(plan)
    elif args.step == "audit":
        audit(plan)
    elif args.step == "scan":
        asyncio.run(scan(plan))
    elif args.step == "report":
        report(plan)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
