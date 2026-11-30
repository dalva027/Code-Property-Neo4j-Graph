"""The figures of the evaluation chapter (docs/evaluation.md), as SVG under eval/results/figures/.

Reads only what the other scripts wrote: eval/results/scale/runs.json and depth.json
(eval/scale.py), eval/results/rustxec/scores.json (eval/rustxec/score.py). A missing input skips its
figure. Colours: the four tools keep one hue each in a fixed order (codegraph, clippy, Semgrep, CodeQL)
across every figure; text stays in neutral ink.

    backend/.venv/bin/python eval/figures.py
"""
import json
import statistics
from pathlib import Path

import matplotlib

matplotlib.use("svg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[1]
RES = ROOT / "eval" / "results"
FIG = RES / "figures"
SURFACE, INK, INK2, GRID = "#fcfcfb", "#0b0b0b", "#52514e", "#e4e3df"
TOOL_COLOR = {"codegraph": "#2a78d6", "clippy": "#eb6834", "semgrep": "#1baf7a", "codeql": "#eda100"}
SERIES = ["#2a78d6", "#eb6834", "#1baf7a", "#eda100"]
CLASSES = ("U", "P", "T", "C")

plt.rcParams.update({
    "figure.facecolor": SURFACE, "axes.facecolor": SURFACE, "savefig.facecolor": SURFACE,
    "axes.edgecolor": GRID, "axes.labelcolor": INK2, "xtick.color": INK2, "ytick.color": INK2,
    "text.color": INK, "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.8, "axes.axisbelow": True,
    "axes.spines.top": False, "axes.spines.right": False, "font.size": 10, "axes.titlesize": 11,
    "axes.titleweight": "bold", "axes.titlelocation": "left", "legend.frameon": False, "svg.fonttype": "none",
})


def save(fig, name: str) -> None:
    FIG.mkdir(parents=True, exist_ok=True)
    fig.tight_layout()
    fig.savefig(FIG / name)
    plt.close(fig)
    print(f"wrote {FIG / name}")


def scale() -> None:
    path = RES / "scale" / "runs.json"
    if not path.exists():
        return
    runs = [r for r in json.loads(path.read_text()) if r["lines"] > 0]
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.6), sharex=True)
    panels = (("Extraction (rust-analyzer)", lambda r: r["extract"]),
              ("Graph work (store, reachability, 35 rules)", lambda r: r["store"] + r["reachability"] + r["analysis"]))
    for ax, (title, value) in zip(axes, panels):
        for mode, color, label in (("extractor", SERIES[0], "extractor"),
                                   ("tree-sitter", SERIES[1], "extractor failed, tree-sitter facts")):
            pts = [(r["lines"] / 1000, max(value(r), 0.01)) for r in runs if r["mode"] == mode]
            if pts:
                ax.scatter(*zip(*pts), s=22, color=color, edgecolor=SURFACE, linewidth=1, label=label, zorder=3)
        ax.set_xscale("log")
        ax.set_yscale("log")
        ax.set_title(title)
        ax.set_xlabel("kLOC (non-blank Rust lines / 1000)")
    axes[0].set_ylabel("seconds")
    axes[1].legend(loc="upper left")
    save(fig, "scale-time.svg")

    # per-rule latency, the rules that ever took longest
    rules: dict[str, list[float]] = {}
    for r in runs:
        for rule, t in (r.get("rule_times") or {}).items():
            rules.setdefault(rule, []).append(t)
    top = sorted(rules, key=lambda k: -max(rules[k]))[:10]
    fig, ax = plt.subplots(figsize=(7, 3.8))
    for i, rule in enumerate(reversed(top)):
        vals = rules[rule]
        ax.scatter(vals, [i] * len(vals), s=10, color=SERIES[0], alpha=0.35, linewidth=0, zorder=3)
        ax.plot([statistics.median(vals)] * 2, [i - 0.3, i + 0.3], color=INK, linewidth=2, zorder=4)
    ax.set_yticks(range(len(top)), list(reversed(top)))
    ax.set_xscale("log")
    ax.set_xlabel("seconds per snapshot (dots); median (bar)")
    ax.set_title("Rule latency, the ten slowest rules")
    save(fig, "rule-latency.svg")


def detection() -> None:
    path = RES / "rustxec" / "scores.json"
    if not path.exists():
        return
    import yaml
    cases = {c["id"]: c for c in yaml.safe_load((ROOT / "eval" / "rustxec" / "cases.yaml").read_text())["cases"]}
    scores = json.loads(path.read_text())
    in_scope = [cid for cid in scores if cases[cid].get("expected_rules")]
    tools = [t for t in TOOL_COLOR if any(t in scores[cid] for cid in scores)]
    groups = [*CLASSES, "all"]
    fig, ax = plt.subplots(figsize=(8, 3.6))
    width = 0.8 / len(tools)
    for j, tool in enumerate(tools):
        xs, ys, labels = [], [], []
        for i, cls in enumerate(groups):
            ids = [c for c in in_scope if cls == "all" or cases[c]["class"] == cls]
            if not ids:
                continue
            hit = sum(1 for c in ids if scores[c].get(tool, {}).get("class_hit"))
            xs.append(i - 0.4 + width * (j + 0.5))
            ys.append(100 * hit / len(ids))
            labels.append(f"{hit}/{len(ids)}")
        bars = ax.bar(xs, ys, width=width - 0.03, color=TOOL_COLOR[tool], label=tool, zorder=3)
        for b, lab in zip(bars, labels):
            ax.annotate(lab, (b.get_x() + b.get_width() / 2, b.get_height()), ha="center", va="bottom",
                        fontsize=7, color=INK2, xytext=(0, 2), textcoords="offset points")
    ax.set_xticks(range(len(groups)), [f"class {g}" if g != "all" else "all in scope" for g in groups])
    ax.set_ylabel("% of in-scope cases detected")
    ax.set_ylim(0, 100)
    ax.set_title("RustXec: class-level detection on the ground truth")
    ax.legend(ncols=len(tools), loc="upper right")
    save(fig, "detection.svg")

    fig, ax = plt.subplots(figsize=(7, 3.4))
    for j, tool in enumerate(tools):
        vals = [scores[c][tool]["noise"].get("all") for c in scores if scores[c].get(tool, {}).get("noise")]
        vals = [v for v in vals if v is not None]
        if not vals:
            continue
        ys = [j + (k % 7 - 3) * 0.04 for k in range(len(vals))]
        ax.scatter([max(v, 0.01) for v in vals], ys, s=12, color=TOOL_COLOR[tool], alpha=0.6, linewidth=0, zorder=3)
        ax.plot([max(statistics.median(vals), 0.01)] * 2, [j - 0.3, j + 0.3], color=INK, linewidth=2, zorder=4)
    ax.set_yticks(range(len(tools)), tools)
    ax.set_xscale("log")
    ax.set_xlabel("defect findings per kLOC on the fixed snapshot (dots: cases; bar: median)")
    ax.set_title("Noise proxy")
    save(fig, "noise.svg")


def depth() -> None:
    path = RES / "scale" / "depth.json"
    if not path.exists():
        return
    import yaml
    cases = {c["id"]: c for c in yaml.safe_load((ROOT / "eval" / "rustxec" / "cases.yaml").read_text())["cases"]}

    def name(cid: str) -> str:
        c = cases.get(cid, {})
        return (c.get("member") or c.get("repo", cid).rstrip("/").rsplit("/", 1)[-1]).rsplit("/", 1)[-1]

    data = json.loads(path.read_text())
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.6))
    for k, r in enumerate(data[:4]):
        color = SERIES[k]
        label = f"{name(r['id'])} ({(r.get('lines') or 0) / 1000:.0f} kLOC)"
        top = max(e["reachable"] for e in r["entry"]) or 1
        axes[0].plot([e["depth"] for e in r["entry"]], [100 * e["reachable"] / top for e in r["entry"]], color=color,
                     linewidth=2, marker="o", markersize=4, label=label)
        tot = [sum(h["findings"].values()) for h in r["hops"]]
        if max(tot) == 0:          # no flow facts (the extractor did not run): nothing to show
            continue
        axes[1].plot([h["hops"] for h in r["hops"]], [100 * t / max(tot) for t in tot], color=color, linewidth=2,
                     marker="o", markersize=4, label=label)
    axes[0].axvline(10, color=INK2, linewidth=1, linestyle=":")
    axes[1].axvline(16, color=INK2, linewidth=1, linestyle=":")
    axes[0].set_title("Entry reachability bound")
    axes[0].set_xlabel("max calls from an entry point (default 10, dotted)")
    axes[0].set_ylabel("% of the most reached")
    axes[1].set_title("Taint propagation bound")
    axes[1].set_xlabel("max flow hops (default 16, dotted)")
    axes[1].set_ylabel("% of the most findings")
    axes[0].legend(fontsize=8, loc="lower right")
    axes[1].legend(fontsize=8, loc="lower right")
    save(fig, "depth.svg")


if __name__ == "__main__":
    scale()
    detection()
    depth()
