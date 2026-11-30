"""U supplement, index (docs/build-plan.md sections 7.3 and 7.8): build `unsound.csv`, the case index
of the second unsafe-code benchmark set, in the column format of eval/rustxec/metadata.csv so that
eval/rustxec/fetch.py and eval/rustxec/localize.py read it unchanged.

Sources, both pinned and read only:
  * the advisory-db checkout `backend/.advisory-db` at ADVISORY_DB_COMMIT (never updated here);
  * Rudra-PoC (github.com/sslab-gatech/Rudra-PoC) at RUDRA_COMMIT, cloned on first use into
    eval/corpus/supplement/Rudra-PoC with fetch.py's git settings (no hooks, no submodules,
    symlinks as plain files). Only the TOML block at the top of each `poc/*.rs` file is read;
    nothing from the clone is built or run.

Selection rule (mechanical; README.md gives it in prose):
  1. candidates (a): advisories with `informational = "unsound"`;
     candidates (b): Rudra-PoC entries (`poc/*.rs`) whose metadata names a `rustsec_id`;
  2. drop withdrawn advisories and unnumbered drafts (RUSTSEC-0000-0000);
  3. keep an advisory only if its `url` or `references` hold a fix link: a github.com commit or
     pull-request URL, or a gitlab.com commit or merge-request URL. Links into the
     RustSec/advisory-db repository are the advisory's own submission and do not count;
  4. drop ids that are already in eval/rustxec/metadata.csv;
  5. merge (a) and (b) by id; `source_set` says which of them a case came from.
No date window is applied. The fix links of a case are its links in the order url, references,
with fragments and duplicates removed; fetch.py uses the first and records the others.

Outputs:
  eval/supplement/unsound.csv      the index: metadata.csv's 15 columns, then source_set,
                                   rudra_class, rudra_bugs, rudra_poc, shared_fix_with
  eval/supplement/candidates.csv   every candidate with the step that kept or dropped it

    backend/.venv/bin/python eval/supplement/index.py
"""
import collections
import csv
import json
import re
import sys
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "eval" / "rustxec"))

from fetch import Failure, git

ADVISORY_DB = ROOT / "backend" / ".advisory-db"
ADVISORY_DB_COMMIT = "965bf9ad083b58e6340d65829d85217b18be9290"
RUDRA_URL = "https://github.com/sslab-gatech/Rudra-PoC"
RUDRA_COMMIT = "6226dd030fffbed5601099cb0e24f73e4150a7f5"      # master on 2026-11-25
RUDRA_DIR = ROOT / "eval" / "corpus" / "supplement" / "Rudra-PoC"
RUSTXEC_METADATA = ROOT / "eval" / "rustxec" / "metadata.csv"
OUT_INDEX = HERE / "unsound.csv"
OUT_CANDIDATES = HERE / "candidates.csv"

COLUMNS = ["id", "package", "date", "categories", "CWE", "url", "references", "severity", "aliases", "keywords",
           "versions", "affected", "affected.functions", "fix commit links", "pov candidate links"]
EXTRA_COLUMNS = ["source_set", "rudra_class", "rudra_bugs", "rudra_poc", "shared_fix_with"]
NA = "[N/A]"

# GitLab means gitlab.com or a self-hosted instance on a gitlab.* host, the hosts fetch.py resolves.
FIX_LINK = re.compile(r"^https://(github\.com/(?P<gh>[^/]+/[^/]+)/(commit|pull)/[0-9a-f]+|"
                      r"gitlab\.[^/]+/(?P<gl>.+?)/-/(commit|merge_requests)/[0-9a-f]+)")
ISSUE_LINK = re.compile(r"^https://(github\.com/[^/]+/[^/]+/issues/\d+|gitlab\.[^/]+/.+?/-/issues/\d+)")
FORGE_LINK = re.compile(r"^https://(github\.com|gitlab\.[^/]+)/")
ADVISORY_DB_REPO = "rustsec/advisory-db"

# Rudra-PoC abbreviations (its README) and the three classes of the Rudra paper the plan refers to.
ANALYZER_ABBR = {"Manual": "M", "UnsafeDestructor": "D", "SendSyncVariance": "SV", "UnsafeDataflow": "UD"}
CLASS_ABBR = {"SendSyncVariance": "SV", "UninitExposure": "UE", "HigherOrderInvariant": "HO",
              "PanicSafety": "PS", "Other": "O"}


def rudra_class(analyzer: str, bug_class: str) -> str:
    """send-sync-variance | panic-safety | unsafe-dataflow (UnsafeDataflow's other patterns:
    uninitialized exposure, higher-order invariant) | other (manual finds outside those patterns)."""
    if bug_class == "SendSyncVariance":
        return "send-sync-variance"
    if bug_class == "PanicSafety":
        return "panic-safety"
    if analyzer == "UnsafeDataflow" or bug_class in ("UninitExposure", "HigherOrderInvariant"):
        return "unsafe-dataflow"
    return "other"


def ensure_rudra() -> None:
    if (RUDRA_DIR / ".git").exists():
        head = git(["rev-parse", "HEAD"], cwd=RUDRA_DIR).strip()
        if head != RUDRA_COMMIT:
            raise SystemExit(f"{RUDRA_DIR} is at {head}, expected the pinned {RUDRA_COMMIT}")
        return
    RUDRA_DIR.mkdir(parents=True, exist_ok=True)
    git(["init", "--quiet", "."], cwd=RUDRA_DIR)
    git(["fetch", "--quiet", "--no-tags", "--no-recurse-submodules", "--depth=1", RUDRA_URL + ".git", RUDRA_COMMIT],
        cwd=RUDRA_DIR)
    git(["checkout", "--quiet", "--detach", RUDRA_COMMIT], cwd=RUDRA_DIR)


def front_matter(path: Path) -> dict:
    m = re.search(r"```toml\n(.*?)```", path.read_text(encoding="utf-8"), re.DOTALL)
    return tomllib.loads(m.group(1)) if m else {}


def load_advisories() -> tuple[dict[str, dict], list[str]]:
    """id -> front matter of every crates/*/RUSTSEC-*.md; unnumbered drafts are returned apart."""
    advisories, drafts = {}, []
    for path in sorted((ADVISORY_DB / "crates").glob("*/RUSTSEC-*.md")):
        front = front_matter(path)
        adv = front.get("advisory") or {}
        if adv.get("id") == "RUSTSEC-0000-0000":
            if adv.get("informational") == "unsound":
                drafts.append(f"{adv.get('package')} ({path.relative_to(ADVISORY_DB)})")
            continue
        advisories[adv["id"]] = front
    return advisories, drafts


def load_rudra() -> tuple[dict[str, dict], int]:
    """rustsec id -> {files, bugs}; and the number of PoC files without a RustSec id."""
    by_id: dict[str, dict] = {}
    without = 0
    for path in sorted((RUDRA_DIR / "poc").glob("*.rs")):
        m = re.search(r"```rudra-poc\n(.*?)```", path.read_text(encoding="utf-8"), re.DOTALL)
        if not m:
            continue        # poc/boilerplate.rs, the template
        meta = tomllib.loads(m.group(1))
        rid = (meta.get("report") or {}).get("rustsec_id")
        if not rid:
            without += 1
            continue
        entry = by_id.setdefault(rid, {"files": [], "bugs": []})
        entry["files"].append(path.name)
        for bug in meta.get("bugs") or []:
            entry["bugs"].append((bug.get("analyzer", "?"), bug.get("bug_class", "?"), int(bug.get("bug_count", 1))))
    return by_id, without


def clean(link: str) -> str:
    return link.split("#", 1)[0].split("?", 1)[0].rstrip("/")


def link_status(adv: dict) -> tuple[str, list[str]]:
    """(status, fix links). status: fix-link | issue-only | advisory-db-only | other-forge-only | no-forge-link."""
    links: list[str] = []
    for link in [adv.get("url")] + list(adv.get("references") or []):
        if link and clean(link) not in links:
            links.append(clean(link))
    fixes, advisory_db = [], []
    for link in links:
        m = FIX_LINK.match(link)
        if m:
            repo = (m.group("gh") or m.group("gl") or "").lower()
            (advisory_db if repo == ADVISORY_DB_REPO else fixes).append(link)
    if fixes:
        return "fix-link", fixes
    if any(ISSUE_LINK.match(link) for link in links):
        return "issue-only", []
    if advisory_db:
        return "advisory-db-only", []
    if any(FORGE_LINK.match(link) for link in links):
        return "other-forge-only", []
    return "no-forge-link", []


def fix_key(link: str) -> str:
    """The fix a link points at, independent of /files, /commits/... suffixes."""
    m = re.match(r"^https://(github\.com/[^/]+/[^/]+/(?:commit|pull)/[0-9a-f]+|gitlab\.[^/]+/.+?/-/(?:commit|merge_requests)/[0-9a-f]+)",
                 link)
    return (m.group(1) if m else link).lower()


def toml_value(value) -> str:
    if isinstance(value, dict):
        return "{ " + ", ".join(f"{json.dumps(k)} = {toml_value(v)}" for k, v in value.items()) + " }"
    return json.dumps(value)


def toml_lines(table: dict) -> str:
    return "\n".join(f"{k} = {toml_value(v)}" for k, v in table.items() if v) or NA


def index_row(front: dict, links: list[str]) -> dict:
    """One metadata.csv row. The advisory's affected functions go into `affected` (as `functions = {..}`,
    the form metadata.csv uses for pyo3), and `affected.functions` stays empty on purpose: every case
    is localized from its fix diff, and localize.py records the advisory's functions as a cross-check,
    as RustXec did for the 32 cases its index lists without them."""
    adv, versions, affected = front["advisory"], front.get("versions") or {}, front.get("affected") or {}
    listed = lambda key: json.dumps(adv[key]) if adv.get(key) else NA
    return {
        "id": adv["id"], "package": adv["package"], "date": str(adv.get("date", "")),
        "categories": json.dumps(adv.get("categories") or []), "CWE": NA,
        "url": adv.get("url") or NA, "references": listed("references"), "severity": adv.get("cvss") or NA,
        "aliases": listed("aliases"), "keywords": listed("keywords"),
        "versions": toml_lines(versions), "affected": toml_lines(affected),
        "affected.functions": NA,
        "fix commit links": "\n".join(links), "pov candidate links": NA,
    }


def main() -> int:
    db_head = git(["rev-parse", "HEAD"], cwd=ADVISORY_DB).strip()
    if db_head != ADVISORY_DB_COMMIT:
        raise SystemExit(f"{ADVISORY_DB} is at {db_head}, the index is defined on {ADVISORY_DB_COMMIT}")
    try:
        ensure_rudra()
    except Failure as err:
        raise SystemExit(f"cannot clone Rudra-PoC: {err}")
    advisories, drafts = load_advisories()
    rudra, rudra_without_id = load_rudra()
    with RUSTXEC_METADATA.open(encoding="utf-8-sig", newline="") as fh:
        in_rustxec = {row["id"] for row in csv.DictReader(fh)}

    unsound_ids = sorted(i for i, f in advisories.items() if f["advisory"].get("informational") == "unsound")
    candidates: dict[str, dict] = {}
    for rid in unsound_ids:
        candidates.setdefault(rid, {"from": set()})["from"].add("unsound")
    for rid in rudra:
        candidates.setdefault(rid, {"from": set()})["from"].add("rudra")

    counts: dict[str, collections.Counter] = {"unsound": collections.Counter(), "rudra": collections.Counter(),
                                              "union": collections.Counter()}
    selected: dict[str, dict] = {}
    for rid, cand in candidates.items():
        front = advisories.get(rid)
        if front is None:
            cand.update(decision="dropped", step="not in advisory-db", links=[])
        elif front["advisory"].get("withdrawn"):
            cand.update(decision="dropped", step="withdrawn", links=[])
        else:
            status, links = link_status(front["advisory"])
            cand["links"] = links
            if status != "fix-link":
                cand.update(decision="dropped", step=status)
            elif rid in in_rustxec:
                cand.update(decision="dropped", step="already in RustXec")
            else:
                cand.update(decision="selected", step="selected")
                selected[rid] = cand
        for source in cand["from"]:
            counts[source][cand["step"]] += 1
        counts["union"][cand["step"]] += 1

    by_fix: dict[str, list[str]] = collections.defaultdict(list)
    for rid, cand in selected.items():
        by_fix[fix_key(cand["links"][0])].append(rid)

    rows = []
    for rid in sorted(selected, reverse=True):          # newest first, like metadata.csv
        cand, front = selected[rid], advisories[rid]
        row = index_row(front, cand["links"])
        row["source_set"] = "both" if len(cand["from"]) == 2 else next(iter(cand["from"]))
        if rid in rudra:
            bugs = rudra[rid]["bugs"]
            row["rudra_class"] = "+".join(sorted({rudra_class(a, b) for a, b, _ in bugs}))
            row["rudra_bugs"] = " / ".join(f"{ANALYZER_ABBR.get(a, a)}-{CLASS_ABBR.get(b, b)} {n}" for a, b, n in bugs)
            row["rudra_poc"] = " ".join(f"poc/{name}" for name in rudra[rid]["files"])
            row["pov candidate links"] = "\n".join(f"{RUDRA_URL}/blob/{RUDRA_COMMIT}/poc/{name}"
                                                   for name in rudra[rid]["files"])
        else:
            row["rudra_class"] = row["rudra_bugs"] = row["rudra_poc"] = ""
        row["shared_fix_with"] = " ".join(sorted(set(by_fix[fix_key(cand["links"][0])]) - {rid}))
        rows.append(row)

    with OUT_INDEX.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=COLUMNS + EXTRA_COLUMNS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)

    with OUT_CANDIDATES.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(["id", "package", "from", "decision", "step", "fix_links", "rudra_bugs"])
        for rid in sorted(candidates, reverse=True):
            cand = candidates[rid]
            package = (advisories.get(rid) or {}).get("advisory", {}).get("package", "")
            bugs = " / ".join(f"{ANALYZER_ABBR.get(a, a)}-{CLASS_ABBR.get(b, b)} {n}"
                              for a, b, n in rudra.get(rid, {}).get("bugs", []))
            writer.writerow([rid, package, "+".join(sorted(cand["from"])), cand["decision"], cand["step"],
                             " ".join(cand.get("links") or []), bugs])

    order = ["not in advisory-db", "withdrawn", "no-forge-link", "other-forge-only", "advisory-db-only", "issue-only",
             "already in RustXec", "selected"]
    print(f"advisory-db {db_head[:8]}, Rudra-PoC {RUDRA_COMMIT[:8]}")
    print(f"unsound advisories: {len(unsound_ids)} numbered, {len(drafts)} unnumbered drafts not counted"
          + (f" ({'; '.join(drafts)})" if drafts else ""))
    print(f"Rudra-PoC: {len(rudra)} RustSec ids; {rudra_without_id} PoC files without one")
    for name in ("unsound", "rudra", "union"):
        c = counts[name]
        print(f"  {name:8} {sum(c.values()):4} candidates: " + ", ".join(f"{k} {c[k]}" for k in order if c[k]))
    sources = collections.Counter(r["source_set"] for r in rows)
    print(f"selected {len(rows)}: " + ", ".join(f"{k} {v}" for k, v in sorted(sources.items())))
    classes = collections.Counter(c for r in rows if r["rudra_class"] for c in r["rudra_class"].split("+"))
    print("  rudra classes: " + ", ".join(f"{k} {v}" for k, v in sorted(classes.items())))
    shared = [ids for ids in by_fix.values() if len(ids) > 1]
    print(f"  {len(shared)} fixes shared by several advisories: " + "; ".join(" ".join(sorted(s)) for s in shared))
    print(f"  advisory names affected functions: {sum('functions =' in r['affected'] for r in rows)}")
    print("  candidates that are RustXec cases, whatever step dropped them: "
          + ", ".join(f"{name} {sum(1 for rid, c in candidates.items() if name in c['from'] and rid in in_rustxec)}"
                      for name in ("unsound", "rudra")))
    print(f"wrote {OUT_INDEX.relative_to(ROOT)} and {OUT_CANDIDATES.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
