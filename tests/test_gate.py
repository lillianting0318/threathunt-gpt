"""
tests/test_gate.py — the CI regression gate's comparison logic (eval/gate.py).

A gate that passes a regression is worse than no gate, and one that fails
on noise gets switched off. These tests pin the rules down at their edges.
No FAISS and no embedding model: the gate's decisions are pure functions
of two snapshots.
"""
import copy

import pytest

from eval import gate
from eval.run_eval import run


class FakeRAG:
    def __init__(self, answers):
        self.answers = answers          # query -> (group, method)

    def resolve_group(self, query):
        return self.answers.get(query, (None, None))


DATASET = [
    {"id": "a", "query": "Fancy Bear", "expected": "APT28", "kind": "alias"},
    {"id": "b", "query": "APT1 report", "expected": "APT1", "kind": "substring_trap"},
    {"id": "c", "query": "Lazerus", "expected": "Lazarus Group", "kind": "typo_or_variant"},
    {"id": "d", "query": "Microsoft", "expected": None, "kind": "out_of_scope"},
    {"id": "e", "query": "hello", "expected": None, "kind": "out_of_scope"},
]

GOOD = {
    "Fancy Bear": ("APT28", "alias"),
    "APT1 report": ("APT1", "word_boundary"),
    # "Lazerus" -> missed, as in the real eval (no fuzzy matching yet)
}


def snap(answers):
    return gate.snapshot(run(DATASET, FakeRAG(answers)))


def run_of(answers, model="all-MiniLM-L6-v2"):
    return {"embed_model": model, "packages": {}, "sets": {"dev": snap(answers)}}


def with_summary(snapshot, **overrides):
    s = copy.deepcopy(snapshot)
    s["summary"].update(overrides)
    return s


# ── the rules ────────────────────────────────────────────────

def test_identical_run_passes():
    assert gate.compare(run_of(GOOD), run_of(GOOD)) == []


def test_a_new_false_match_fails_the_gate():
    worse = {**GOOD, "Microsoft": ("admin@338", "semantic")}
    failures = gate.compare(run_of(GOOD), run_of(worse))
    assert any("false-match" in f for f in failures)


def test_a_new_wrong_group_fails_even_when_accuracy_is_within_tolerance():
    base = snap(GOOD)
    cur = with_summary(base, wrong_group_rate_in_scope=base["summary"]["wrong_group_rate_in_scope"] + 0.01)
    failures = gate.check_set("dev", base, cur)
    assert failures and "wrong-group" in failures[0]


@pytest.mark.parametrize("drop, should_fail", [(0.0, False), (0.019, False), (0.02, False), (0.021, True)])
def test_accuracy_may_drop_at_most_two_points(drop, should_fail):
    base = snap(GOOD)
    cur = with_summary(base, accuracy=base["summary"]["accuracy"] - drop)
    assert bool(gate.check_set("dev", base, cur)) is should_fail


def test_improvements_never_fail():
    better = {**GOOD, "Lazerus": ("Lazarus Group", "fuzzy")}
    assert gate.compare(run_of(GOOD), run_of(better)) == []


def test_changed_dataset_fails_and_asks_for_a_new_baseline():
    base = snap(GOOD)
    cur = copy.deepcopy(base)
    del cur["outcomes"]["e"]
    failures = gate.check_set("dev", base, cur)
    assert failures and "--update-baseline" in failures[0]


def test_changed_embedding_model_fails():
    failures = gate.compare(run_of(GOOD), run_of(GOOD, model="some-other-model"))
    assert failures and "embedding model" in failures[0]


def test_set_missing_from_baseline_fails():
    baseline = run_of(GOOD)
    current = run_of(GOOD)
    current["sets"]["test_v1"] = snap(GOOD)
    failures = gate.compare(baseline, current)
    assert any(f.startswith("test_v1") for f in failures)


# ── naming the queries that changed ──────────────────────────

def test_changed_queries_sorts_by_severity():
    after = {
        "Fancy Bear": (None, None),                    # correct -> missed: regressed
        "APT1 report": ("APT1", "word_boundary"),      # unchanged
        "Lazerus": ("Lazarus Group", "fuzzy"),         # missed -> correct: improved
    }
    before_answers = {**GOOD, "Microsoft": ("admin@338", "semantic")}
    after["Microsoft"] = ("FIN7", "semantic")          # wrong -> a different wrong: changed

    diff = gate.changed_queries(snap(before_answers), snap(after))

    assert [r["id"] for r in diff["regressed"]] == ["a"]
    assert [r["id"] for r in diff["improved"]] == ["c"]
    assert [r["id"] for r in diff["changed"]] == ["d"]


def test_missed_to_wrong_counts_as_a_regression():
    after = {**GOOD, "Lazerus": ("Lazarus", "substring")}   # a wrong group is worse than none
    diff = gate.changed_queries(snap(GOOD), snap(after))
    assert [r["id"] for r in diff["regressed"]] == ["c"]


def test_snapshot_keeps_every_query_outcome():
    s = snap(GOOD)
    assert set(s["outcomes"]) == {"a", "b", "c", "d", "e"}
    assert s["outcomes"]["c"]["outcome"] == "missed"
    assert s["summary"]["n"] == 5
