"""Normalize the output of every compared tool to one finding shape (docs/build-plan.md, RQ2).

Each tool's SARIF (or, for clippy, its JSON diagnostics converted to SARIF by eval/tools/cargo_tools.py)
becomes a list of `Norm` findings: tool, rule, file relative to the scanned member, line span, an
ordinal level, and the vulnerability class the finding speaks to (U unsafe, P panic and denial of
service, T injection, C cryptography, D dependency) or None when it is not a security finding.

A finding's class comes from, in order: an explicit per-tool rule table (codegraph's rule catalogue,
clippy's lints, Semgrep's Rust rules), then the CWE tags of the rule in the SARIF driver (CodeQL).
Rules that only report that unsafe or FFI code exists, not a defect (codegraph U1, U2, U5,
clippy's undocumented_unsafe_blocks, Semgrep's unsafe-usage), are kept apart as `surface`: they are
reported, but never count as detecting a vulnerability (eval/rustxec/README.md, the rubric).
"""
import gzip
import json
import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from urllib.parse import unquote, urlparse

CLASSES = ("U", "P", "T", "C")

# codegraph: rule -> class. Quality rules and dependency rules have no class here.
CODEGRAPH = {
    "dangerous-unsafe-op": "U", "unsafe-send-sync-impl": "U",
    "unsafe-reachable-from-entry": "U", "undocumented-unsafe": "U", "ffi-surface": "U",
    "panic-reachable-from-entry": "P", "unchecked-index": "P", "unbounded-recursion": "P",
    "overflow-candidate": "P", "unbounded-allocation": "P",
    "command-injection": "T", "sql-injection": "T", "path-traversal": "T", "ssrf": "T",
    "unsafe-length-from-input": "T", "open-redirect": "T", "header-injection": "T",
    "weak-hash-algorithm": "C", "weak-password-hashing": "C", "insecure-randomness": "C",
    "hardcoded-secret": "C", "tls-verification-disabled": "C", "insecure-cipher-or-mode": "C",
    "weak-kdf-parameters": "C",
    "vulnerable-dependency": "D", "vulnerable-api-reachable": "D", "vulnerable-crate-used": "D",
    "vulnerable-dependency-unused": "D", "unmaintained-or-unsound-dependency": "D",
}
CODEGRAPH_SURFACE = {"unsafe-reachable-from-entry", "undocumented-unsafe", "ffi-surface"}

# clippy: the restriction lints of the Phase 2 comparison plus the default-on lints that speak to
# memory safety or panics. Lints not listed are ignored.
CLIPPY = {
    "unwrap_used": "P", "expect_used": "P", "panic": "P", "unreachable": "P", "todo": "P",
    "unimplemented": "P", "indexing_slicing": "P", "arithmetic_side_effects": "P",
    "undocumented_unsafe_blocks": "U", "missing_safety_doc": "U", "multiple_unsafe_ops_per_block": "U",
    "uninit_vec": "U", "uninit_assumed_init": "U", "mut_from_ref": "U", "not_unsafe_ptr_arg_deref": "U",
    "cast_ptr_alignment": "U", "transmute_ptr_to_ptr": "U", "transmute_ptr_to_ref": "U",
    "transmute_undefined_repr": "U", "unsound_collection_transmute": "U", "size_of_in_element_count": "U",
    "cast_slice_from_raw_parts": "U", "invalid_null_ptr_usage": "U", "zst_offset": "U",
    "mem_replace_with_uninit": "U", "transmuting_null": "U", "wrong_transmute": "U", "crosspointer_transmute": "U",
    "non_send_fields_in_send_ty": "U",
}
CLIPPY_SURFACE = {"undocumented_unsafe_blocks", "missing_safety_doc", "multiple_unsafe_ops_per_block"}
# The lints the clippy runner forces on, beyond clippy's defaults (restriction and pedantic groups).
CLIPPY_FORCED = ["unwrap_used", "expect_used", "panic", "unreachable", "todo", "unimplemented",
                 "indexing_slicing", "arithmetic_side_effects", "undocumented_unsafe_blocks",
                 "multiple_unsafe_ops_per_block", "non_send_fields_in_send_ty"]

# Semgrep's Rust rules (semgrep-rules/rust/lang/security), by the last component of the rule id.
SEMGREP = {
    "unsafe-usage": "U", "insecure-hashes": "C", "ssl-verify-none": "C", "reqwest-accept-invalid": "C",
    "rustls-dangerous": "C", "reqwest-set-sensitive": "C", "args": "T", "args-os": "T", "current-exe": "T",
    "temp-dir": "T",
}
SEMGREP_SURFACE = {"unsafe-usage"}

# CWE -> class, for tools that tag their rules with CWEs (CodeQL).
CWE_CLASS = {
    **dict.fromkeys([78, 88, 89, 22, 23, 36, 73, 918, 79, 80, 117, 601, 113, 93, 1333, 730, 94, 95, 74, 20, 643,
                     90, 611, 776, 134], "T"),
    **dict.fromkeys([770, 789, 400, 674, 190, 191, 129, 248, 835, 369, 1284, 606], "P"),
    **dict.fromkeys([119, 120, 121, 122, 125, 787, 416, 415, 476, 825, 824, 908, 457, 362, 366, 662, 843,
                     763, 762, 590, 401, 467, 131, 680, 704], "U"),
    **dict.fromkeys([327, 328, 338, 330, 798, 259, 321, 295, 297, 319, 311, 312, 313, 315, 359, 532, 916, 760,
                     759, 614, 1004, 326, 347, 757, 780, 523, 200, 209], "C"),
}
LEVEL_RANK = {"error": 0, "warning": 1, "note": 2, "none": 3}
SEVERITY_RANK = {"critical": 0, "error": 1, "warning": 2, "info": 3}
CONFIDENCE_RANK = {"high": 0, "medium": 1, "low": 2}


@dataclass
class Norm:
    tool: str
    rule: str
    file: str                  # relative to the scanned member, posix
    line: int
    line_end: int
    cls: str | None            # U P T C D, or None
    surface: bool              # reports that unsafe/FFI exists, not a defect
    rank: tuple                # smaller is more severe: (severity, confidence) or (level,)
    message: str = ""
    function: str | None = None    # enclosing function's qualified name, filled by `locate`
    props: dict = field(default_factory=dict)

    @property
    def defect(self) -> bool:
        return self.cls in CLASSES and not self.surface


def read_json(path: Path) -> dict:
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8") as fh:
        return json.load(fh)


def write_json(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(tmp, "wt", encoding="utf-8") as fh:
        json.dump(data, fh, separators=(",", ":"))
    tmp.replace(path)


def _rel(uri: str, root: str | None) -> str:
    """A SARIF artifact URI as a path relative to the scanned member."""
    if uri.startswith("file:"):
        uri = unquote(urlparse(uri).path)
    path = PurePosixPath(uri)
    if path.is_absolute() and root:
        try:
            return path.relative_to(root).as_posix()
        except ValueError:
            return path.as_posix()
    parts = [p for p in path.parts if p != "."]
    return PurePosixPath(*parts).as_posix() if parts else ""


def _cwe_numbers(tags: list[str]) -> list[int]:
    out = []
    for tag in tags or []:
        m = re.search(r"cwe[-/](\d+)", tag, re.IGNORECASE)
        if m:
            out.append(int(m.group(1)))
    return out


def classify(tool: str, rule: str, tags: list[str] | None = None) -> tuple[str | None, bool]:
    """(class, surface) for one rule of one tool."""
    if tool == "codegraph":
        return CODEGRAPH.get(rule), rule in CODEGRAPH_SURFACE
    if tool == "clippy":
        lint = rule.removeprefix("clippy::")
        return CLIPPY.get(lint), lint in CLIPPY_SURFACE
    if tool == "semgrep":
        last = rule.rsplit(".", 1)[-1]
        return SEMGREP.get(last), last in SEMGREP_SURFACE
    for cwe in _cwe_numbers(tags or []):
        if cwe in CWE_CLASS:
            return CWE_CLASS[cwe], False
    return None, False


def from_sarif(log: dict, tool: str, root: str | None = None) -> list[Norm]:
    """Every result of every run in a SARIF log, normalized. `root` is the scanned member's absolute
    path, for tools that write absolute URIs."""
    out: list[Norm] = []
    for run in log.get("runs", []):
        driver = run.get("tool", {}).get("driver", {})
        rules = driver.get("rules", []) or []
        extensions = [r for ext in run.get("tool", {}).get("extensions", []) or [] for r in ext.get("rules", []) or []]
        by_id = {r.get("id"): r for r in [*rules, *extensions]}
        for res in run.get("results", []):
            rule_id = res.get("ruleId") or (rules[res["ruleIndex"]]["id"] if "ruleIndex" in res else "?")
            desc = by_id.get(rule_id, {})
            if tool == "semgrep":         # ids carry the rule file's path: keep the rule's own name
                rule_id = rule_id.rsplit(".", 1)[-1]
            tags = (desc.get("properties") or {}).get("tags", [])
            cls, surface = classify(tool, rule_id, tags)
            locs = res.get("locations") or []
            if not locs:
                continue
            phys = locs[0].get("physicalLocation", {})
            uri = phys.get("artifactLocation", {}).get("uri", "")
            region = phys.get("region", {})
            line = int(region.get("startLine", 0) or 0)
            end = int(region.get("endLine", line) or line)
            props = res.get("properties") or {}
            if tool == "codegraph":
                rank = (SEVERITY_RANK.get(props.get("severity"), 9), CONFIDENCE_RANK.get(props.get("confidence"), 9))
            else:
                level = res.get("level") or (desc.get("defaultConfiguration") or {}).get("level") or "warning"
                sev = (desc.get("properties") or {}).get("security-severity")
                rank = (LEVEL_RANK.get(level, 9), -float(sev) if sev else 0.0)
            out.append(Norm(tool=tool, rule=rule_id, file=_rel(uri, root), line=line, line_end=max(end, line),
                            cls=cls, surface=surface, rank=rank,
                            message=(res.get("message") or {}).get("text", "")[:300], props=props))
    return out


class Functions:
    """The function spans of one snapshot (from run.py's graph dump), to put each finding in its
    innermost enclosing function, and the call graph for one-hop detection."""

    def __init__(self, graph: dict) -> None:
        self.rows = graph.get("functions", [])
        self.by_file: dict[str, list[dict]] = {}
        for f in self.rows:
            if f.get("file") and f.get("start"):
                self.by_file.setdefault(f["file"], []).append(f)
        self.neighbours: dict[str, set[str]] = {}
        for e in graph.get("calls", []):
            self.neighbours.setdefault(e["caller"], set()).add(e["callee"])
            self.neighbours.setdefault(e["callee"], set()).add(e["caller"])
        self.info = {f["qname"]: f for f in self.rows}

    def innermost(self, file: str, line: int) -> str | None:
        best, best_size = None, 0
        for f in self.by_file.get(file, ()):
            end = f["end"] or f["start"]
            if f["start"] <= line <= end and (best is None or end - f["start"] < best_size):
                best, best_size = f, end - f["start"]
        return best["qname"] if best else None

    def locate(self, findings: list[Norm]) -> None:
        for n in findings:
            if n.function is None and n.line:
                n.function = self.innermost(n.file, n.line)
