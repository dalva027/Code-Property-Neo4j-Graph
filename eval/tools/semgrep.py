"""RQ2: Semgrep's Rust rules on the same snapshots as codegraph (docs/build-plan.md section 7.4, step 3).

Semgrep runs on the host from its own virtualenv, with metrics off and the rules read from a pinned
clone of semgrep-rules (rust/lang/security, ten rules), never from the registry. It builds nothing.
Its own defaults apply (it skips what .gitignore and its default .semgrepignore list, test
directories among them). Output per snapshot, under eval/corpus/runs/semgrep/:

    <id>/<snapshot>.sarif.json.gz      Semgrep's SARIF
    runs.jsonl                         one line per run: status, time, result count, versions

Set up once (eval/README.md, "Comparison tools"):

    python3 -m venv eval/corpus/tools/semgrep-venv
    eval/corpus/tools/semgrep-venv/bin/pip install semgrep==1.187.0
    git clone https://github.com/semgrep/semgrep-rules eval/corpus/tools/semgrep-rules
    git -C eval/corpus/tools/semgrep-rules checkout a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2

    python3 eval/tools/semgrep.py [--cases eval/rustxec/cases.yaml] [--corpus ...] [case id ...]
"""
import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "eval"))

from tools.common import cases_from, finished, record

TOOLS = ROOT / "eval" / "corpus" / "tools"
SEMGREP = TOOLS / "semgrep-venv" / "bin" / "semgrep"
RULES = TOOLS / "semgrep-rules" / "rust" / "lang" / "security"


def versions() -> dict:
    out = subprocess.run([SEMGREP, "--version"], capture_output=True, text=True, check=False).stdout.strip()
    commit = subprocess.run(["git", "-C", str(RULES), "rev-parse", "--short=10", "HEAD"], capture_output=True,
                            text=True, check=False).stdout.strip()
    return {"semgrep": out, "semgrep_rules": commit, "rules": sorted(p.stem for p in RULES.glob("*.yml"))}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("ids", nargs="*")
    ap.add_argument("--cases", type=Path, default=ROOT / "eval" / "rustxec" / "cases.yaml")
    ap.add_argument("--corpus", type=Path, default=ROOT / "eval" / "corpus" / "rustxec")
    ap.add_argument("--out", type=Path, default=ROOT / "eval" / "corpus" / "runs" / "semgrep")
    ap.add_argument("--snapshot", choices=["vuln", "fixed", "both"], default="both")
    ap.add_argument("--all-files", action="store_true",
                    help="scan files git does not track (for copies under the gitignored eval/corpus)")
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    pins = versions()
    done = set() if args.force else finished(args.out)
    snaps = ("vuln", "fixed") if args.snapshot == "both" else (args.snapshot,)
    todo = [(c, s) for c in cases_from(args.cases, args.ids) for s in snaps
            if (c["id"], s) not in done and (args.corpus / c["id"] / s).is_dir()]
    print(f"{len(todo)} snapshot(s); {pins['semgrep']}, rules {pins['semgrep_rules']}", flush=True)
    for n, (case, snap) in enumerate(todo, 1):
        root = args.corpus / case["id"] / snap / case["member"]
        target = (args.out / case["id"] / f"{snap}.sarif.json").resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        t = time.perf_counter()
        proc = subprocess.run(
            [SEMGREP, "scan", "--config", str(RULES), "--sarif", "--output", str(target), "--metrics=off",
             "--disable-version-check", "--quiet", "--timeout", "30", "--jobs", "2",
             *(["--no-git-ignore"] if args.all_files else []), "."],
            cwd=root, capture_output=True, text=True, timeout=3600, check=False)
        wall = round(time.perf_counter() - t, 1)
        ok = proc.returncode in (0, 1) and target.exists()
        results = 0
        if ok:
            log = json.loads(target.read_text())
            results = sum(len(r.get("results", [])) for r in log.get("runs", []))
            subprocess.run(["gzip", "-f", str(target)], check=True)
        record(args.out, {"id": case["id"], "snapshot": snap, "status": "ok" if ok else "error", "wall": wall,
                          "results": results, "versions": pins,
                          **({} if ok else {"error": (proc.stderr or proc.stdout)[-1500:]})})
        print(f"[{n}/{len(todo)}] {case['id']} {snap:5} {'ok' if ok else 'error':5} {wall:6.1f}s {results} results",
              flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
