"""Unit tests for the metric code the evaluation tables rest on. No Neo4j, no Docker:

    backend/.venv/bin/python -m pytest eval/tests -q
"""
import sys
from pathlib import Path

import pytest

EVAL = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(EVAL))
sys.path.insert(0, str(EVAL / "rustxec"))

from dbench import satisfies
from sarif_norm import Functions, Norm, classify, from_sarif
from score import Truth, expected_rank, lands, truth_of


def norm(rank: tuple, file: str = "src/a.rs", line: int = 1, rule: str = "r", cls: str = "U") -> Norm:
    return Norm(tool="t", rule=rule, file=file, line=line, line_end=line, cls=cls, surface=False, rank=rank)


def test_expected_rank_breaks_ties_at_random():
    a, b, c, d = norm((1, 0)), norm((1, 0)), norm((2, 0)), norm((0, 0))
    assert expected_rank([a, b, c], [a]) == 1.5            # tied with one false finding
    assert expected_rank([a, b, c, d], [a]) == 2.5         # one false finding strictly above
    assert expected_rank([a, b, c], [a, b]) == 1.0         # both tied findings are true
    assert expected_rank([a, b, c], [c]) == 3.0
    assert expected_rank([a], []) is None


def test_truth_paths_are_made_relative_to_the_member():
    case = {"member": "openssl", "ground_truth": [
        {"file": "openssl/src/md.rs", "function": "crate.md.Md.fetch", "lines": [99, 117]},
        {"file": "other/src/x.rs", "function": "crate.x", "lines": [1, 5]},
        {"file": "openssl/src/y.rs", "function": "crate.y", "lines": [1, 5], "outside_member": True},
        {"file": None, "advisory_path": "openssl::gone"}]}
    t = truth_of(case)
    assert (t[0].file, t[0].span, t[0].outside) == ("src/md.rs", (99, 117), False)
    assert t[1].file is None and t[1].outside
    assert t[2].file is None and t[2].outside
    assert t[3].file is None


def test_a_finding_lands_inside_a_function_span_or_anywhere_in_a_file_level_case():
    truth = [Truth("src/a.rs", (10, 20), True, False), Truth("src/b.rs", (5, 6), False, False)]
    assert lands(norm((0,), "src/a.rs", 10), truth, "function")
    assert not lands(norm((0,), "src/a.rs", 21), truth, "function")
    assert lands(norm((0,), "src/b.rs", 5), truth, "function")          # file-level entry with a line range
    assert not lands(norm((0,), "src/b.rs", 50), truth, "function")
    assert lands(norm((0,), "src/b.rs", 50), truth, "file")             # file granularity: any line
    assert not lands(norm((0,), "src/c.rs", 1), truth, "file")


@pytest.mark.parametrize(("tool", "rule", "tags", "expected"), [
    ("codegraph", "dangerous-unsafe-op", None, ("U", False)),
    ("codegraph", "undocumented-unsafe", None, ("U", True)),
    ("codegraph", "unsafe-length-from-input", None, ("T", False)),
    ("clippy", "clippy::unwrap_used", None, ("P", False)),
    ("clippy", "clippy::undocumented_unsafe_blocks", None, ("U", True)),
    ("clippy", "clippy::needless_return", None, (None, False)),
    ("semgrep", "unsafe-usage", None, ("U", True)),
    ("semgrep", "insecure-hashes", None, ("C", False)),
    ("codeql", "rust/path-injection", ["security", "external/cwe/cwe-022"], ("T", False)),
    ("codeql", "rust/access-invalid-pointer", ["external/cwe/cwe-825"], ("U", False)),
    ("codeql", "rust/uncontrolled-allocation-size", ["external/cwe/cwe-770"], ("P", False)),
    ("codeql", "rust/diagnostic", ["maintainability"], (None, False)),
])
def test_classify(tool, rule, tags, expected):
    assert classify(tool, rule, tags) == expected


def test_from_sarif_makes_absolute_uris_relative_and_reads_cwe_tags():
    log = {"runs": [{"tool": {"driver": {"name": "x", "rules": [
        {"id": "rust/sql-injection", "properties": {"tags": ["external/cwe/cwe-089"], "security-severity": "8.8"}}]}},
        "results": [{"ruleId": "rust/sql-injection", "level": "error", "message": {"text": "m"},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": "file:///w/crate/src/db.rs"},
                                                         "region": {"startLine": 7}}}]}]}]}
    [n] = from_sarif(log, "codeql", root="/w/crate")
    assert (n.file, n.line, n.cls, n.defect) == ("src/db.rs", 7, "T", True)
    assert n.rank == (0, -8.8)


def test_innermost_function_and_call_neighbours():
    fns = Functions({"functions": [{"qname": "outer", "file": "a.rs", "start": 1, "end": 50},
                                   {"qname": "inner", "file": "a.rs", "start": 10, "end": 20}],
                     "calls": [{"caller": "outer", "callee": "x"}]})
    assert fns.innermost("a.rs", 15) == "inner"
    assert fns.innermost("a.rs", 30) == "outer"
    assert fns.innermost("b.rs", 1) is None
    assert fns.neighbours["x"] == {"outer"}


@pytest.mark.parametrize(("version", "requirement", "ok"), [
    ("0.10.71", ">= 0.10.39, < 0.10.72", True),
    ("0.10.72", ">= 0.10.39, < 0.10.72", False),
    ("0.3.3", "<= 0.3.3", True),
    ("1.0.0-rc.1", ">= 1.0.0", False),         # a pre-release sorts before its release
    ("0.10.0-rc.3", ">= 0.10.0-rc.3", True),
    ("0.5.6", "^0.5.2", True),
    ("0.6.0", "^0.5.2", False),
    ("2.1.1", "*", True),
])
def test_satisfies(version, requirement, ok):
    assert satisfies(version, requirement) is ok
