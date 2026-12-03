"""Tests for static ruleset analysis (smartcrack.rulestatic).

The load-bearing property is soundness: a rule is dropped only when, for every base word in the
relevant universe, the rule's output provably fails the policy's class requirements. The tests pin
that against a brute-force ground truth in two universes:

* wordlist-aware: the universe is a concrete wordlist, so the check is exhaustive and complete (a
  dropped rule must satisfy for NO word in the list);
* base-word-independent: the universe is every word, so we brute-force a rich adversarial sample and
  assert no sampled word is a counterexample.

If either check ever fails, static analysis has dropped a rule that could have produced a crack.
"""

from __future__ import annotations

import itertools
from pathlib import Path

import pytest
from typer.testing import CliRunner

from smartcrack.cli import app
from smartcrack.plugins.rule_parser import apply_hashcat_rule
from smartcrack.policyprune import parse_policy
from smartcrack.rulestatic import (
    ALL_CLASSES,
    analyze_ruleset,
    reachable_classes,
    wordlist_profiles,
    write_kept_rules,
)

runner = CliRunner()


# A base-word sample built to be adversarial for the base-word-independent universe: every single
# class, class-rich words, caseless-alphabetic and astral characters, and empty/short/long cases.
BASE_WORDS: tuple[str, ...] = (
    "",
    "a",
    "A",
    "7",
    "!",
    "あ",
    "password",
    "Password",
    "PASSWORD",
    "Passw0rd!",
    "p@ssw0rd",
    "Tr0ub4dor&3",
    "aA1!xyZ9#",
    "漢aA1!",
    "correcthorsebatterystaple",
    "ABCDEFGH",
    "12345678",
    "!@#$%^&*",
    "Ab1!Ab1!Ab1!",
    "😀A1!bc",
)

POLICIES: tuple[str, ...] = (
    "8",  # length only
    "8:l",
    "8:u",
    "8:d",
    "8:s",
    "8:ul",
    "8:uld",
    "8:ulds",
    "8:3of4",
    "8:4of5",
)


def _resolvable_rules() -> list[str]:
    """A broad set of rules built only from the resolvable operators, to exercise the analyser."""
    singles = ["l", "u", "c", "r", "d", ":", "$1", "$!", "$a", "^1", "^A", "^!", "T0", "T3"]
    rules = set(singles)
    for a, b in itertools.product(singles, repeat=2):
        rules.add(a + b)
    for a, b, c in itertools.product(["l", "u", "c", "$1", "$!", "^A", "T0"], repeat=3):
        rules.add(a + b + c)
    return sorted(rules)


class TestReachableClasses:
    def test_lowercase_forecloses_upper(self) -> None:
        assert "upper" not in reachable_classes("l", ALL_CLASSES)
        assert "lower" in reachable_classes("l", ALL_CLASSES)

    def test_uppercase_forecloses_lower(self) -> None:
        assert "lower" not in reachable_classes("u", ALL_CLASSES)
        assert "upper" in reachable_classes("u", ALL_CLASSES)

    def test_append_after_fold_reintroduces_class(self) -> None:
        # lowercase then append 'A' -> upper is reachable again via the literal.
        assert "upper" in reachable_classes("l$A", ALL_CLASSES)

    def test_capitalize_keeps_both_cases(self) -> None:
        reach = reachable_classes("c", ALL_CLASSES)
        assert {"lower", "upper"} <= reach

    def test_all_digit_word_capitalized_has_no_letters(self) -> None:
        # A word that is only digits stays caseless under capitalize.
        assert reachable_classes("c", frozenset({"digit"})) == frozenset({"digit"})

    def test_unresolvable_rule_is_none(self) -> None:
        assert reachable_classes("se3", ALL_CLASSES) is None  # substitution is unresolvable


class TestSoundnessWordlistAware:
    """Exhaustive: a rule dropped for a concrete wordlist must satisfy for no word in that list."""

    @pytest.mark.parametrize("policy_spec", POLICIES)
    def test_no_dropped_rule_can_satisfy_any_word(self, policy_spec: str) -> None:
        policy = parse_policy(policy_spec)
        profiles = wordlist_profiles(BASE_WORDS)
        plan = analyze_ruleset(_resolvable_rules(), policy, profiles=profiles)

        for rule in plan.dropped:
            for word in BASE_WORDS:
                assert not policy.satisfied_by(
                    apply_hashcat_rule(rule, word)
                ), f"rule {rule!r} dropped under {policy_spec} but satisfies for {word!r}"

    @pytest.mark.parametrize("policy_spec", POLICIES)
    def test_every_rule_is_either_kept_or_dropped(self, policy_spec: str) -> None:
        policy = parse_policy(policy_spec)
        rules = _resolvable_rules()
        plan = analyze_ruleset(rules, policy, profiles=wordlist_profiles(BASE_WORDS))
        assert sorted([*plan.kept, *plan.dropped]) == sorted(rules)


class TestSoundnessBaseWordIndependent:
    """A rule dropped base-word-independently must satisfy for none of the adversarial sample."""

    @pytest.mark.parametrize("policy_spec", POLICIES)
    def test_no_dropped_rule_satisfies_adversarial_sample(self, policy_spec: str) -> None:
        policy = parse_policy(policy_spec)
        plan = analyze_ruleset(_resolvable_rules(), policy)  # no profiles -> all-classes universe
        assert plan.profiles == ()

        for rule in plan.dropped:
            for word in BASE_WORDS:
                assert not policy.satisfied_by(
                    apply_hashcat_rule(rule, word)
                ), f"rule {rule!r} dropped (base-word-independent) but satisfies for {word!r}"


class TestFiresOnExpectedCases:
    def test_uppercase_dropped_when_lower_required(self) -> None:
        plan = analyze_ruleset(["u", "c", ":"], parse_policy("8:ul"))
        assert "u" in plan.dropped
        assert "c" in plan.kept  # capitalize can yield both cases

    def test_lowercase_family_dropped_when_upper_required(self) -> None:
        plan = analyze_ruleset(["l", "l$1", "c"], parse_policy("8:u"))
        assert set(plan.dropped) == {"l", "l$1"}
        assert "c" in plan.kept

    def test_lowercase_wordlist_drops_non_capitalizing_rules(self) -> None:
        # The real win: on an all-lowercase list under 8:ul, only rules that add uppercase survive.
        words = ["password", "letmein", "football", "dragon"]
        profiles = wordlist_profiles(words)
        rules = [":", "r", "d", "$1", "^1", "u", "c", "c$1", "c$!"]
        plan = analyze_ruleset(rules, parse_policy("8:ul"), profiles=profiles)
        assert set(plan.dropped) == {":", "r", "d", "$1", "^1", "u"}
        assert set(plan.kept) == {"c", "c$1", "c$!"}

    def test_unresolvable_rules_always_kept(self) -> None:
        plan = analyze_ruleset(["se3", "sa@", "u"], parse_policy("8:ul"))
        assert plan.unresolvable_kept == 2
        assert "se3" in plan.kept and "sa@" in plan.kept


class TestDropsNothingWhereItCannot:
    def test_nofm_policy_drops_no_resolvable_rule(self) -> None:
        # An arbitrary / class-rich base word always meets an N-of-M count, so nothing is droppable.
        plan = analyze_ruleset(_resolvable_rules(), parse_policy("8:3of4"))
        assert plan.dropped == ()

    def test_length_only_policy_drops_nothing(self) -> None:
        plan = analyze_ruleset(_resolvable_rules(), parse_policy("12"))
        assert plan.dropped == ()


class TestBenchProofZeroLoss:
    def test_dropping_useless_rules_loses_no_in_policy_cracks(self) -> None:
        from smartcrack.bench.rulestatic import run_rulestatic_proof

        # A lowercase base run under 8:ul: capitalize-family rules reach the in-policy targets in the
        # tail; the non-capitalizing rules cannot, so dropping them must lose nothing.
        base = ["summer", "winter", "dragon", "monkey", "flower"]
        targets = ["Summer1", "Winter22", "Dragon99", "Flower07"]  # tail, all satisfy 8:ul
        corpus = base + ["filler"] * 20 + targets
        rules = [":", "r", "d", "$1", "^1", "u", "c$1", "c$2$2", "c$9$9", "c$0$7"]

        proof = run_rulestatic_proof(
            corpus,
            rules,
            parse_policy("8:ul"),
            base_size=5,
            target_start=len(base) + 20,
            target_count=len(targets),
        )

        assert proof.rules_dropped > 0
        assert proof.full_cracks > 0
        assert proof.lost_cracks == 0


class TestWriteAndCli:
    def test_write_kept_rules_roundtrip(self, tmp_path: Path) -> None:
        plan = analyze_ruleset(["u", "c", ":"], parse_policy("8:ul"))
        out = tmp_path / "pruned.rule"
        write_kept_rules(plan, out)

        assert out.read_text(encoding="utf-8").splitlines() == list(plan.kept)

    def test_prune_rules_cli_drops_and_writes(self, tmp_path: Path) -> None:
        rules = tmp_path / "in.rule"
        rules.write_text("u\nc\n:\n$1\n", encoding="utf-8")
        wordlist = tmp_path / "wl.txt"
        wordlist.write_text("password\nletmein\n", encoding="utf-8")
        out = tmp_path / "pruned.rule"

        result = runner.invoke(
            app,
            [
                "prune-rules",
                "--rules",
                str(rules),
                "--policy",
                "8:ul",
                "--wordlist",
                str(wordlist),
                "-o",
                str(out),
                "--authorized",
            ],
        )

        assert result.exit_code == 0, result.output
        kept = out.read_text(encoding="utf-8").splitlines()
        assert kept == ["c"]  # only capitalize can add uppercase to a lowercase word
        assert "hashcat" in result.output
