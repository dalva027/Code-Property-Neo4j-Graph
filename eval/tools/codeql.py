"""RQ2: CodeQL's Rust queries on the same snapshots as codegraph (docs/build-plan.md section 6, Phase 5).

CodeQL's Rust extractor (build mode `none`) loads the workspace with rust-analyzer and runs cargo
for build scripts and proc macros, so it runs like clippy: in the `codegraph-eval-build` image,
memory-capped, with `--network none`, after `eval/tools/cargo_tools.py fetch` has downloaded the
dependency sources. The CodeQL bundle (linux-arm64 or linux64 to match Docker) is unpacked under
eval/corpus/tools/codeql:

    curl -LO https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.27.6/codeql-bundle-linux-arm64.tar.gz
    # sha256 b582b902bf31528a2dcb35b6dbdad58287cefb0f02f33dcc0ccdfd1b3f80a581
    tar xzf codeql-bundle-linux-arm64.tar.gz -C eval/corpus/tools

    python3 eval/tools/codeql.py [--suite rust-security-extended] [--classes UPTC] [case id ...]

The database is built inside the container and thrown away; the SARIF goes to
eval/corpus/runs/codeql/<id>/<snapshot>.sarif.json.gz, with a runs.jsonl index (resumable).
"""
import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "eval"))

from sarif_norm import from_sarif, read_json

from tools.common import cases_from, finished, record

CODEQL = ROOT / "eval" / "corpus" / "tools" / "codeql" / "codeql"
IMAGE = os.environ.get("CODEGRAPH_EVAL_IMAGE", "codegraph-eval-build")
MEMORY = os.environ.get("CODEGRAPH_EVAL_MEMORY", "2600m")
RAM = os.environ.get("CODEGRAPH_CODEQL_RAM", "1700")       # MB for CodeQL's evaluator, below the cap
OUT = ROOT / "eval" / "corpus" / "runs" / "codeql"


def run(case: dict, snap: str, corpus: Path, suite: str) -> dict:
    root = corpus / case["id"] / snap / case["member"]
    sarif = (OUT / case["id"] / f"{snap}.sarif.json").resolve()
    sarif.parent.mkdir(parents=True, exist_ok=True)
    script = (
        f"set -e; {CODEQL} version --format=terse; "
        f"{CODEQL} database create /tmp/db --language=rust --build-mode=none --source-root=. --threads=2 "
        f"--ram={RAM} --overwrite -O cargo_target_dir=/target/{case['id']}-codeql >/tmp/create.log 2>&1 "
        "|| { tail -40 /tmp/create.log; exit 3; }; "
        f"{CODEQL} database analyze /tmp/db codeql/rust-queries:codeql-suites/{suite}.qls --format=sarif-latest "
        f"--output={sarif} --threads=2 --ram={RAM} --no-print-diagnostics-summary >/tmp/analyze.log 2>&1 "
        "|| { tail -40 /tmp/analyze.log; exit 4; }; "
        "grep -i 'extracted\\|files' /tmp/create.log | tail -3; "
        f"rm -rf /target/{case['id']}-codeql"
    )
    cmd = ["docker", "run", "--rm", "-i", "--network", "none", "--memory", MEMORY, "--memory-swap", MEMORY,
           "-v", f"{ROOT}:{ROOT}", "-w", str(root),
           "-v", "codegraph-cargo-registry:/usr/local/cargo/registry", "-v", "codegraph-cargo-git:/usr/local/cargo/git",
           "-v", "codegraph-eval-target:/target", "-e", "CARGO_NET_OFFLINE=true", "-e", "CARGO_BUILD_JOBS=2",
           IMAGE, "sh", "-c", script]
    t = time.perf_counter()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=5400, check=False)
        rc, out, err = proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        rc, out, err = 124, "", "timeout after 90 minutes"
    wall = round(time.perf_counter() - t, 1)
    ok = rc == 0 and sarif.exists()
    results = 0
    if ok:
        results = len(from_sarif(read_json(sarif), "codeql"))
        subprocess.run(["gzip", "-f", str(sarif)], check=True)
    return {"id": case["id"], "snapshot": snap, "status": "ok" if ok else "error", "wall": wall, "results": results,
            "versions": {"codeql": out.splitlines()[0] if out else None, "suite": suite},
            **({} if ok else {"error": (out + err)[-2500:]})}


def main() -> int:
    global OUT
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("ids", nargs="*")
    ap.add_argument("--cases", type=Path, default=ROOT / "eval" / "rustxec" / "cases.yaml")
    ap.add_argument("--corpus", type=Path, default=ROOT / "eval" / "corpus" / "rustxec")
    ap.add_argument("--suite", default="rust-security-extended")
    ap.add_argument("--classes", default="UPTC")
    ap.add_argument("--in-scope-or", default="", help="also run cases of other classes when in scope, e.g. UP")
    ap.add_argument("--snapshot", choices=["vuln", "fixed", "both"], default="both")
    ap.add_argument("--in-scope-only", action="store_true", help="only cases with a non-empty expected_rules")
    ap.add_argument("--out", type=Path, default=OUT)
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    args.corpus = args.corpus.resolve()          # docker -w needs an absolute path
    OUT = args.out
    done = set() if args.force else finished(OUT)
    cases = [c for c in cases_from(args.cases, args.ids)
             if (c["class"] in args.classes or (c["class"] in args.in_scope_or and c.get("expected_rules")))
             and (not args.in_scope_only or c.get("expected_rules"))]
    snaps = ("vuln", "fixed") if args.snapshot == "both" else (args.snapshot,)
    todo = [(c, s) for c in cases for s in snaps if (c["id"], s) not in done and (args.corpus / c["id"] / s).is_dir()]
    print(f"{len(todo)} snapshot(s)", flush=True)
    for n, (case, snap) in enumerate(todo, 1):
        rec = run(case, snap, args.corpus, args.suite)
        record(OUT, rec)
        print(f"[{n}/{len(todo)}] {case['id']} {snap:5} {rec['status']:5} {rec['wall']:7.1f}s {rec['results']} results",
              flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
