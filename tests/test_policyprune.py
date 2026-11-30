"""Tests for the policy keyspace pruner (smartcrack.policyprune) and the prune / bench-prune CLIs.

The load-bearing property is zero loss: a (base word, rule) candidate is dropped only when the rule
is one the engine executes exactly AND the resulting candidate provably violates the policy, so a
crack the policy allows is never pruned. The tests assert that against a brute-force ground truth.
"""

from __future__ import annotations

from pathlib import Path
from typing import ClassVar

import pytest
from typer.testing import CliRunner

from smartcrack.plugins.rule_parser import apply_hashcat_rule
from smartcrack.policyprune import (
    Policy,
    char_classes,
    parse_policy,
    prune_attack,
    rule_is_resolvable,
    write_plan,
)


class TestCharClasses:
    def test_detects_each_class(self) -> None:
        assert char_classes("aA1!") == frozenset({"lower", "upper", "digit", "special"})
        assert char_classes("abc") == frozenset({"lower"})
        assert char_classes("") == frozenset()


class TestParsePolicy:
    def test_explicit_classes(self) -> None:
        pol = parse_policy("8:uld")
        assert pol.min_len == 8
        assert pol.required == frozenset({"upper", "lower", "digit"})
        assert pol.min_class_count == 3

    def test_n_of_four(self) -> None:
        pol = parse_policy("10:3of4")
        assert pol.min_len == 10
        assert pol.required == frozenset()
        assert pol.min_class_count == 3

    def test_length_only(self) -> None:
        pol = parse_policy("12")
        assert pol == Policy(12, frozenset(), 0)

    def test_bad_class_letter_raises(self) -> None:
        with pytest.raises(ValueError):
            parse_policy("8:xyz")

    def test_non_numeric_length_raises(self) -> None:
        with pytest.raises(ValueError):
            parse_policy("eight:uld")


class TestPolicySatisfiedBy:
    def test_requires_length_and_classes(self) -> None:
        pol = parse_policy("8:ulds")
        assert pol.satisfied_by("Summer2024!")
        assert not pol.satisfied_by("Summer!")  # too short
        assert not pol.satisfied_by("summer2024!")  # no upper

    def test_n_of_four_counts_distinct_classes(self) -> None:
        pol = parse_policy("8:3of4")
        assert pol.satisfied_by("Summer24")  # upper+lower+digit = 3
        assert not pol.satisfied_by("summer24")  # only 2 classes


class TestRuleIsResolvable:
    def test_stock_operators_resolve(self) -> None:
        for rule in ("c", "l", "u", "r", "d", ":", "$1", "^x", "c$2$0$2$4$!", "T0$9"):
            assert rule_is_resolvable(rule), rule

    def test_unsupported_operators_do_not(self) -> None:
        for rule in ("sa@", "i0X", "o1a", "@a", "*12"):
            assert not rule_is_resolvable(rule), rule


def _brute_force_kept(base: list[str], rules: list[str], pol: Policy) -> set[tuple[str, str]]:
    """Ground truth: every pair whose rule is unresolvable, plus every resolvable pair that complies."""
    kept = set()
    for w in base:
        for r in rules:
            if not rule_is_resolvable(r) or pol.satisfied_by(apply_hashcat_rule(r, w)):
                kept.add((w, r))
    return kept


def _plan_kept(plan) -> set[tuple[str, str]]:
    return {(w, r) for part in plan.partitions for w in part.words for r in part.rules}


class TestPruneAttack:
    BASE: ClassVar[list[str]] = ["summer", "cat", "london", "ab"]
    RULES: ClassVar[list[str]] = ["c$2$0$2$4$!", "$1", "c", "sa@"]  # sa@ is unresolvable

    def test_zero_loss_exact_match_when_no_merge(self) -> None:
        pol = parse_policy("8:ulds")
        plan = prune_attack(self.BASE, self.RULES, pol, max_partitions=24)

        assert _plan_kept(plan) == _brute_force_kept(self.BASE, self.RULES, pol)
        assert plan.full_candidates == 16
        assert plan.rules_unresolvable == 1

    def test_never_keeps_a_provably_impossible_pair(self) -> None:
        pol = parse_policy("8:ulds")
        plan = prune_attack(self.BASE, self.RULES, pol)
        for w, r in _plan_kept(plan):
            if rule_is_resolvable(r):
                assert pol.satisfied_by(apply_hashcat_rule(r, w)), (w, r)

    def test_unresolvable_rule_kept_for_every_word(self) -> None:
        pol = parse_policy("8:ulds")
        plan = prune_attack(self.BASE, self.RULES, pol)
        kept = _plan_kept(plan)
        for w in self.BASE:
            assert (w, "sa@") in kept

    def test_prunes_a_real_fraction(self) -> None:
        pol = parse_policy("8:ulds")
        plan = prune_attack(self.BASE, self.RULES, pol)
        assert 0 < plan.kept_candidates < plan.full_candidates
        assert plan.pruned_fraction > 0.5

    def test_tail_merge_stays_lossless(self) -> None:
        # Force many partitions down to one merged catch-all; it must not drop any kept pair.
        pol = parse_policy("8:ulds")
        full = prune_attack(self.BASE, self.RULES, pol, max_partitions=99)
        merged = prune_attack(self.BASE, self.RULES, pol, max_partitions=1)
        assert _plan_kept(merged) >= _plan_kept(full)  # merge only ever re-admits, never drops


class TestWritePlan:
    def test_writes_wordlist_rule_pairs_and_commands(self, tmp_path: Path) -> None:
        pol = parse_policy("8:ulds")
        plan = prune_attack(["summer", "london"], ["c$2$0$2$4$!", "$1"], pol)
        cmds = write_plan(plan, tmp_path, hash_file="open.txt", mode=3200)

        assert cmds and all(c.startswith("hashcat -m 3200 -a 0 open.txt") for c in cmds)
        assert (tmp_path / "prune_00.txt").exists()
        assert (tmp_path / "prune_00.rule").exists()


class TestPruneCommand:
    def test_prune_writes_subattacks_and_reports(self, tmp_path: Path) -> None:
        from smartcrack.cli import app

        words = tmp_path / "base.txt"
        words.write_text("summer\nlondon\ncat\nab\npassword\nwinter\n", encoding="utf-8")
        rules = Path(__file__).resolve().parents[1] / "src/smartcrack/bench/fixtures/stock.rule"
        out = tmp_path / "pruned"

        result = CliRunner().invoke(
            app,
            [
                "prune", "--rules", str(rules), "--policy", "8:uld",
                "--wordlist", str(words), "--out-dir", str(out),
                "--type", "bcrypt", "--authorized",
            ],
        )
        assert result.exit_code == 0, result.stdout
        assert "pruned" in result.stdout.lower()
        assert list(out.glob("prune_*.txt"))

    def test_prune_rejects_bad_policy(self, tmp_path: Path) -> None:
        from smartcrack.cli import app

        words = tmp_path / "base.txt"
        words.write_text("summer\n", encoding="utf-8")
        rules = Path(__file__).resolve().parents[1] / "src/smartcrack/bench/fixtures/stock.rule"
        result = CliRunner().invoke(
            app,
            ["prune", "--rules", str(rules), "--policy", "8:zzz",
             "--wordlist", str(words), "--authorized"],
        )
        assert result.exit_code == 1


class TestBenchPruneCommand:
    def test_bench_prune_runs(self, tmp_path: Path) -> None:
        from smartcrack.bench.cli import bench_app

        lines = ["summer", "london", "winter", "arsenal"] * 50
        lines += ["Summer2024!", "London2023!", "Winter2022#"] * 300
        corpus = tmp_path / "corpus.txt"
        corpus.write_text("\n".join(lines) + "\n", encoding="utf-8")

        result = CliRunner().invoke(
            bench_app,
            ["prune", "--corpus", str(corpus), "--policy", "8:ulds",
             "--base-size", "20", "--max-scan", "5000"],
        )
        assert result.exit_code == 0, result.stdout
        assert "pruned" in result.stdout.lower()
