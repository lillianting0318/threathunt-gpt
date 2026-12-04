"""
eval/gate.py — group-resolution regression gate (runs in CI).

Runs the group-resolution eval on the sets the current design was built
against (dev + test v1), compares the result with the committed baseline
(eval/baseline.json), and exits 1 on a regression.

Rules (wrong is worse than missed, see eval/README.md):
  - out-of-scope false-match rate may not rise at all
  - in-scope wrong-group rate may not rise at all
  - accuracy may drop by at most 2 points, so a few new misses are tolerated
  - the datasets and the embedding model must be the ones the baseline used

Test v2 is deliberately NOT gated. Once CI shows which v2 queries fail,
fixing them would turn the sealed test set into another dev set.

No LLM is called: the only model involved is the local embedding model
used by Pass 4, so the gate is free and gives the same answer on every run.

Run from the repo root:
    python -m eval.gate                     # compare with the baseline
    python -m eval.gate --update-baseline   # write a new baseline; commit it on its own
"""

import argparse
import json
import os
import sys
from importlib import metadata

from eval.run_eval import load_dataset, run, summarize

GATE_SETS = {
    "dev":     "eval/dataset.jsonl",
    "test_v1": "eval/group_test.jsonl",
}
BASELINE_PATH = "eval/baseline.json"
CURRENT_PATH = "eval/results/gate_current.json"

MAX_ACCURACY_DROP = 0.02
_EPS = 1e-9  # rates are fractions of small integers; never compare floats exactly

# Recorded so a failure caused by a library upgrade (different embeddings,
# not different code) is easy to recognize.
TRACKED_PACKAGES = ("torch", "sentence-transformers", "transformers", "faiss-cpu", "numpy")

# Higher = worse. A wrong group is worse than no group.
_SEVERITY = {"correct": 0, "missed": 1, "wrong": 2}


# ─────────────────────────────────────────────────────────────
# Building a snapshot
# ─────────────────────────────────────────────────────────────

def package_versions():
    versions = {}
    for name in TRACKED_PACKAGES:
        try:
            versions[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            versions[name] = None
    return versions


def snapshot(results):
    """What the baseline keeps for one eval set: the metrics, plus every
    query's outcome so a failure can name the queries that changed."""
    return {
        "summary": summarize(results),
        "outcomes": {
            r["id"]: {
                "query":    r["query"],
                "expected": r["expected"],
                "actual":   r["actual"],
                "method":   r["method"],
                "outcome":  r["outcome"],
            }
            for r in results
        },
    }


def evaluate(rag, gate_sets=GATE_SETS):
    return {name: snapshot(run(load_dataset(path), rag)) for name, path in gate_sets.items()}


# ─────────────────────────────────────────────────────────────
# Comparing with the baseline (pure functions, unit-tested)
# ─────────────────────────────────────────────────────────────

def check_set(name, base, cur):
    """Failure messages for one eval set; an empty list means it passed."""
    if set(base["outcomes"]) != set(cur["outcomes"]):
        return [f"{name}: the dataset no longer matches the baseline (queries added or removed). "
                f"Rerun with --update-baseline and commit the new baseline on its own."]

    b, c = base["summary"], cur["summary"]
    failures = []
    if c["accuracy"] < b["accuracy"] - MAX_ACCURACY_DROP - _EPS:
        failures.append(f"{name}: accuracy fell {b['accuracy']:.1%} -> {c['accuracy']:.1%} "
                        f"(more than {MAX_ACCURACY_DROP * 100:.0f} points)")
    if c["false_match_rate_out_of_scope"] > b["false_match_rate_out_of_scope"] + _EPS:
        failures.append(f"{name}: out-of-scope false-match rate rose "
                        f"{b['false_match_rate_out_of_scope']:.1%} -> {c['false_match_rate_out_of_scope']:.1%}")
    if c["wrong_group_rate_in_scope"] > b["wrong_group_rate_in_scope"] + _EPS:
        failures.append(f"{name}: in-scope wrong-group rate rose "
                        f"{b['wrong_group_rate_in_scope']:.1%} -> {c['wrong_group_rate_in_scope']:.1%}")
    return failures


def changed_queries(base, cur):
    """Split the queries whose result differs from the baseline into
    regressed (worse outcome), improved (better outcome) and changed
    (same outcome, different group, e.g. one wrong group for another)."""
    regressed, improved, changed = [], [], []
    for qid, after in cur["outcomes"].items():
        before = base["outcomes"].get(qid)
        if before is None:
            continue
        if (before["outcome"], before["actual"]) == (after["outcome"], after["actual"]):
            continue
        row = {"id": qid, "query": after["query"], "expected": after["expected"],
               "before": before, "after": after}
        delta = _SEVERITY[after["outcome"]] - _SEVERITY[before["outcome"]]
        (regressed if delta > 0 else improved if delta < 0 else changed).append(row)
    return {"regressed": regressed, "improved": improved, "changed": changed}


def compare(baseline, current):
    """All failure messages for a run; an empty list means the gate passed."""
    if baseline.get("embed_model") != current.get("embed_model"):
        return [f"embedding model changed: {baseline.get('embed_model')} -> {current.get('embed_model')}. "
                f"Pass 4 scores are not comparable; rerun with --update-baseline."]
    failures = []
    for name, cur in current["sets"].items():
        base = baseline["sets"].get(name)
        if base is None:
            failures.append(f"{name}: not in the baseline. Rerun with --update-baseline.")
            continue
        failures.extend(check_set(name, base, cur))
    return failures


# ─────────────────────────────────────────────────────────────
# Reporting
# ─────────────────────────────────────────────────────────────

def _fmt_result(r):
    return f"{r['actual'] or 'none'} ({r['method'] or 'none'}, {r['outcome']})"


def print_report(baseline, current):
    for name, cur in current["sets"].items():
        base = baseline["sets"].get(name)
        if base is None:
            continue
        b, c = base["summary"], cur["summary"]
        print(f"\n[{name}]  n={c['n']}")
        print(f"  {'metric':<34}{'baseline':>10}{'current':>10}")
        for key, label in (("accuracy", "accuracy"),
                           ("false_match_rate_out_of_scope", "out-of-scope false-match rate"),
                           ("wrong_group_rate_in_scope", "in-scope wrong-group rate")):
            print(f"  {label:<34}{b[key]:>10.1%}{c[key]:>10.1%}")

        if set(base["outcomes"]) != set(cur["outcomes"]):
            continue
        diff = changed_queries(base, cur)
        for kind in ("regressed", "changed", "improved"):
            for r in diff[kind]:
                print(f"  {kind:<9} {r['id']:<8} {r['query'][:40]!r:<44} expected {r['expected']}: "
                      f"{_fmt_result(r['before'])} -> {_fmt_result(r['after'])}")

    base_pkgs, cur_pkgs = baseline.get("packages", {}), current.get("packages", {})
    drift = {k: (base_pkgs.get(k), cur_pkgs.get(k)) for k in TRACKED_PACKAGES
             if base_pkgs.get(k) != cur_pkgs.get(k)}
    if drift:
        print("\nnote: package versions differ from the baseline run "
              "(a Pass 4 change may come from different embeddings, not from the code):")
        for k, (was, now) in drift.items():
            print(f"  {k}: {was} -> {now}")


# ─────────────────────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────────────────────

def _write_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
        f.write("\n")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--update-baseline", action="store_true",
                    help=f"write the current results to {BASELINE_PATH} instead of comparing")
    args = ap.parse_args(argv)

    # Imported here so the comparison logic can be tested without FAISS or the model.
    from rag_engine import RAGEngine, EMBED_MODEL

    rag = RAGEngine()  # built once: loads the embedding model and the enriched index
    current = {"embed_model": EMBED_MODEL, "packages": package_versions(), "sets": evaluate(rag)}
    _write_json(CURRENT_PATH, current)  # CI uploads this, pass or fail

    if args.update_baseline:
        _write_json(BASELINE_PATH, current)
        for name, s in current["sets"].items():
            m = s["summary"]
            print(f"{name}: accuracy {m['accuracy']:.1%}, "
                  f"false-match {m['false_match_rate_out_of_scope']:.1%}, "
                  f"wrong-group {m['wrong_group_rate_in_scope']:.1%}")
        print(f"\nbaseline written -> {BASELINE_PATH}. Review the diff and commit it on its own.")
        return 0

    if not os.path.exists(BASELINE_PATH):
        print(f"No baseline at {BASELINE_PATH}. Run: python -m eval.gate --update-baseline", file=sys.stderr)
        return 1
    with open(BASELINE_PATH, encoding="utf-8") as f:
        baseline = json.load(f)

    print_report(baseline, current)
    failures = compare(baseline, current)
    if failures:
        print("\nGATE FAILED:")
        for msg in failures:
            print(f"  - {msg}")
        return 1
    print("\nGATE PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
