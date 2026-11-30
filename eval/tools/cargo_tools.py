"""RQ2: clippy and cargo-geiger on the same snapshots as codegraph (docs/build-plan.md section 6, Phase 5).

Both tools compile the scanned crate and its dependencies, so third-party build scripts and proc
macros run. They run in the `codegraph-eval-build` image (eval/tools/Dockerfile), one crate at a
time, memory-capped, and always with `--network none`. The one step with network access is `fetch`,
which only downloads sources (`cargo fetch`, which writes a Cargo.lock first when the snapshot has
none; resolution happens today, so dependency versions can be newer than at the snapshot's date).

    python3 eval/tools/cargo_tools.py fetch  [case id ...]   # network on, nothing is compiled
    python3 eval/tools/cargo_tools.py clippy [case id ...]   # network off; vuln and fixed
    python3 eval/tools/cargo_tools.py geiger [case id ...]   # network off; vuln only

clippy runs with clippy's defaults plus the restriction lints of `sarif_norm.CLIPPY_FORCED`, with
`--cap-lints warn` so that an old `#![deny(warnings)]` does not turn a new compiler's warnings into
errors. Its JSON diagnostics become SARIF under eval/corpus/runs/clippy/<id>/<snapshot>.sarif.json.gz.
geiger's JSON report is kept as eval/corpus/runs/geiger/<id>/vuln.json.gz. Both directories have a
runs.jsonl index; a snapshot that already succeeded is not rerun without --force. Build target
directories live in the `codegraph-eval-target` volume and are removed after each case.
"""
import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "eval"))

from sarif_norm import CLIPPY_FORCED, write_json

from tools.common import cases_from, finished, record

IMAGE = os.environ.get("CODEGRAPH_EVAL_IMAGE", "codegraph-eval-build")
MEMORY = os.environ.get("CODEGRAPH_EVAL_MEMORY", "2600m")
JOBS = os.environ.get("CODEGRAPH_EVAL_JOBS", "2")
RUNS = ROOT / "eval" / "corpus" / "runs"
TAG = ""             # "-synthetic" etc.: run directories become clippy-synthetic, ...
VOLUMES = ["-v", "codegraph-cargo-registry:/usr/local/cargo/registry", "-v", "codegraph-cargo-git:/usr/local/cargo/git",
           "-v", "codegraph-eval-target:/target", "-v", "codegraph-cargo-geiger:/opt/geiger"]
MARK = "@@codegraph-eval@@"


def docker(cwd: Path, script: str, network: bool, target: str, timeout: int) -> tuple[int, str, str]:
    cmd = ["docker", "run", "--rm", "-i", "--memory", MEMORY, "--memory-swap", MEMORY,
           *([] if network else ["--network", "none"]),
           "-v", f"{ROOT}:{ROOT}", "-w", str(cwd), *VOLUMES,
           "-e", f"CARGO_TARGET_DIR=/target/{target}", "-e", f"CARGO_BUILD_JOBS={JOBS}",
           "-e", "CARGO_TERM_COLOR=never", "-e", "CARGO_NET_OFFLINE=" + ("false" if network else "true"),
           IMAGE, "sh", "-c", script]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout, check=False)
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        return 124, (exc.stdout or b"").decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or ""), "timeout"


def clean(target: str) -> None:
    subprocess.run(["docker", "run", "--rm", "-v", "codegraph-eval-target:/target", IMAGE, "rm", "-rf",
                    f"/target/{target}"], capture_output=True, check=False)


def clippy_sarif(stdout: str, workspace: Path) -> tuple[dict, int]:
    """SARIF from cargo's JSON messages: one result per clippy diagnostic's primary span."""
    rules: dict[str, int] = {}
    results = []
    for line in stdout.splitlines():
        if not line.startswith("{"):
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if msg.get("reason") != "compiler-message":
            continue
        diag = msg.get("message") or {}
        code = (diag.get("code") or {}).get("code") or ""
        if not code.startswith("clippy::"):
            continue
        span = next((s for s in diag.get("spans", []) if s.get("is_primary")), None)
        if span is None:
            continue
        path = Path(span["file_name"])
        path = path if path.is_absolute() else workspace / path
        rules.setdefault(code, len(rules))
        results.append({
            "ruleId": code, "ruleIndex": rules[code],
            "level": {"error": "error", "warning": "warning"}.get(diag.get("level"), "note"),
            "message": {"text": diag.get("message", "")},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": path.resolve().as_uri()},
                "region": {"startLine": span["line_start"], "endLine": span["line_end"]}}}],
        })
    log = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "clippy",
                                                               "rules": [{"id": r} for r in rules]}},
                                          "results": results}]}
    return log, len(results)


def fetch(case: dict, corpus: Path) -> None:
    for snap in ("vuln", "fixed"):
        root = corpus / case["id"] / snap / case["member"]
        if not root.is_dir():
            continue
        t = time.perf_counter()
        rc, _, err = docker(root, "cargo fetch", network=True, target=case["id"], timeout=1800)
        status = "ok" if rc == 0 else "error"
        record(RUNS / f"fetch{TAG}", {"id": case["id"], "snapshot": snap, "status": status,
                                "wall": round(time.perf_counter() - t, 1),
                                **({} if rc == 0 else {"error": err[-1500:]})})
        print(f"fetch {case['id']} {snap:5} {status} {round(time.perf_counter() - t, 1)}s", flush=True)


def clippy(case: dict, corpus: Path, force: bool) -> None:
    done = set() if force else finished(RUNS / f"clippy{TAG}")
    lints = " ".join(f"-W clippy::{lint}" for lint in CLIPPY_FORCED)
    for snap in ("vuln", "fixed"):
        root = corpus / case["id"] / snap / case["member"]
        if (case["id"], snap) in done or not root.is_dir():
            continue
        script = (f"echo {MARK}$(cargo locate-project --workspace --message-format plain --offline); "
                  "cargo --version; cargo clippy --version; "
                  f"cargo clippy --offline --message-format=json -- --cap-lints warn {lints}; echo {MARK}exit=$?")
        t = time.perf_counter()
        rc, out, err = docker(root, script, network=False, target=case["id"], timeout=2700)
        wall = round(time.perf_counter() - t, 1)
        marks = [line[len(MARK):] for line in out.splitlines() if line.startswith(MARK)]
        manifest = Path(marks[0]) if marks and marks[0].endswith("Cargo.toml") else root / "Cargo.toml"
        exit_code = next((int(m.split("=", 1)[1]) for m in marks if m.startswith("exit=")), rc)
        log, n = clippy_sarif(out, manifest.parent)
        versions = [line for line in out.splitlines() if line.startswith(("cargo ", "clippy "))][:2]
        write_json(RUNS / f"clippy{TAG}" / case["id"] / f"{snap}.sarif.json.gz", log)
        status = "ok" if exit_code == 0 else "error"
        record(RUNS / f"clippy{TAG}", {"id": case["id"], "snapshot": snap, "status": status, "wall": wall, "results": n,
                                 "versions": {"tools": versions, "forced_lints": CLIPPY_FORCED},
                                 **({} if status == "ok" else {"error": (err or out)[-2000:]})})
        print(f"clippy {case['id']} {snap:5} {status} {wall}s {n} results", flush=True)


def geiger(case: dict, corpus: Path, force: bool) -> None:
    done = set() if force else finished(RUNS / f"geiger{TAG}")
    if (case["id"], "vuln") in done:
        return
    root = corpus / case["id"] / "vuln" / case["member"]
    t = time.perf_counter()
    _rc, out, err = docker(root, "/opt/geiger/bin/cargo-geiger --offline --output-format Json", network=False,
                          target=case["id"] + "-geiger", timeout=2700)
    wall = round(time.perf_counter() - t, 1)
    report = None
    for line in out.splitlines():
        if line.startswith("{"):
            try:
                report = json.loads(line)
            except json.JSONDecodeError:
                pass
    if report is not None:
        write_json(RUNS / f"geiger{TAG}" / case["id"] / "vuln.json.gz", report)
    status = "ok" if report is not None else "error"
    record(RUNS / f"geiger{TAG}", {"id": case["id"], "snapshot": "vuln", "status": status, "wall": wall,
                             **({} if status == "ok" else {"error": err[-2000:]})})
    print(f"geiger {case['id']} vuln  {status} {wall}s", flush=True)
    clean(case["id"] + "-geiger")


def main() -> int:
    global TAG
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("step", choices=["fetch", "clippy", "geiger"])
    ap.add_argument("ids", nargs="*")
    ap.add_argument("--cases", type=Path, default=ROOT / "eval" / "rustxec" / "cases.yaml")
    ap.add_argument("--corpus", type=Path, default=ROOT / "eval" / "corpus" / "rustxec")
    ap.add_argument("--classes", default="UPTC", help="only cases of these classes (geiger: U by default)")
    ap.add_argument("--tag", default="", help="suffix of the run directories, e.g. synthetic -> clippy-synthetic")
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    args.corpus = args.corpus.resolve()          # docker -w needs an absolute path
    TAG = f"-{args.tag}" if args.tag else ""
    cases = [c for c in cases_from(args.cases, args.ids) if c["class"] in args.classes]
    for case in cases:
        if args.step == "fetch":
            fetch(case, args.corpus)
        elif args.step == "clippy":
            clippy(case, args.corpus, args.force)
            clean(case["id"])
        else:
            geiger(case, args.corpus, args.force)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
