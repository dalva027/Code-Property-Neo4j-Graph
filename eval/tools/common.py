"""Helpers shared by the comparison-tool runners in eval/tools/: the case list and a resumable
per-run index (runs.jsonl, one JSON object per line; the last record of a snapshot wins)."""
import json
from datetime import UTC, datetime
from pathlib import Path

import yaml


def cases_from(path: Path, ids: list[str] | None = None) -> list[dict]:
    """The cases of a frozen cases.yaml that are not excluded, optionally only the given ids."""
    cases = [c for c in yaml.safe_load(path.read_text())["cases"] if not c.get("excluded")]
    return [c for c in cases if not ids or c["id"] in ids]


def records(out: Path) -> dict[tuple[str, str], dict]:
    """The last record per (case, snapshot) of a runs.jsonl."""
    index = out / "runs.jsonl"
    last: dict[tuple[str, str], dict] = {}
    if index.exists():
        for line in index.read_text().splitlines():
            if line.strip():
                r = json.loads(line)
                last[(r["id"], r["snapshot"])] = r
    return last


def finished(out: Path) -> set[tuple[str, str]]:
    return {key for key, r in records(out).items() if r.get("status") == "ok"}


def record(out: Path, data: dict) -> None:
    out.mkdir(parents=True, exist_ok=True)
    data = {"at": datetime.now(UTC).isoformat(timespec="seconds"), **data}
    with open(out / "runs.jsonl", "a") as fh:
        fh.write(json.dumps(data) + "\n")
