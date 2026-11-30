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
    filter_stream,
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

    def test_caseless_alphabetic_is_its_own_category(self) -> None:
        # Hiragana 'a' is alphabetic but neither upper nor lower: the fifth Windows category, not
        # 'special'. Mapping it to 'special' would undercount classes and prune a valid candidate.
        assert char_classes("あ") == frozenset({"other"})
        assert char_classes("あ!") == frozenset({"other", "special"})

    def test_unicode_digit_is_special_not_a_windows_digit(self) -> None:
        # Windows counts only base-10 ASCII 0-9 as 'digit'. Python str.isdigit() also matches
        # superscripts and other scripts' numerals, which a DC buckets as non-alphanumeric
        # (special). Counting them as 'digit' would drop a candidate a DC accepts (a false prune).
        assert char_classes("²") == frozenset({"special"})  # superscript two
        assert char_classes("٣") == frozenset({"special"})  # Arabic-Indic digit three
        assert char_classes("Abcdef1²") == frozenset({"upper", "lower", "digit", "special"})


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

    def test_n_of_five_is_accepted(self) -> None:
        assert parse_policy("8:3of5").min_class_count == 3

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

    def test_caseless_category_counts_so_valid_candidate_is_not_pruned(self) -> None:
        # Windows counts 3 of FIVE categories; a caseless letter is the fifth. A candidate meeting
        # the policy via caseless + digit + special must be kept, or the zero-loss guarantee breaks.
        pol = parse_policy("8:3of4")
        assert pol.satisfied_by("ああ12345!")  # other + digit + special = 3 categories, len 8

    def test_length_counts_utf16_code_units(self) -> None:
        # An astral character is two UTF-16 code units, as a DC counts length; never pruned as short.
        pol = parse_policy("8")
        assert pol.satisfied_by("\U0001f600" * 4)  # 4 code points = 8 UTF-16 code units

    def test_unicode_digit_provides_special_so_candidate_is_kept(self) -> None:
        # 'Abcdef1٣' is upper+lower+ASCII-digit+special (the Arabic-Indic numeral is special to a
        # DC), so it satisfies 8:ulds and a DC accepts it. The pruner must not drop it. Before the
        # ASCII-digit fix the numeral counted as 'digit', the candidate showed only 3 classes, and
        # 8:ulds wrongly dropped it: a zero-loss break.
        pol = parse_policy("8:ulds")
        assert pol.satisfied_by("Abcdef1٣")


class TestRuleIsResolvable:
    def test_stock_operators_resolve(self) -> None:
        for rule in ("c", "l", "u", "r", "d", ":", "$1", "^x", "c$2$0$2$4$!", "T0$9"):
            assert rule_is_resolvable(rule), rule

    def test_unsupported_operators_do_not(self) -> None:
        for rule in ("sa@", "i0X", "o1a", "@a", "*12"):
            assert not rule_is_resolvable(rule), rule

    def test_toggle_with_non_digit_position_is_unresolvable(self) -> None:
        # hashcat 'TA' toggles position 10 (A=10 in its position encoding); the engine only computes
        # single ASCII-digit positions, so TA must be unresolvable (kept, never pruned), not resolved
        # via int('A'), which used to crash the prune planner.
        assert not rule_is_resolvable("TA")
        assert rule_is_resolvable("T0")


class TestToggleRuleSafety:
    """Regression: a toggle-at-letter-position rule must never crash the prune path."""

    def test_apply_toggle_letter_position_does_not_crash(self) -> None:
        assert isinstance(apply_hashcat_rule("TA", "password"), str)

    def test_prune_attack_keeps_unresolvable_toggle_without_crashing(self) -> None:
        pol = parse_policy("6")
        plan = prune_attack(["password"], ["TA", ":"], pol)
        kept = {(w, r) for part in plan.partitions for w in part.words for r in part.rules}
        assert ("password", "TA") in kept  # unresolvable -> kept, zero-loss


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


class TestPredicateAndFilterStream:
    """The streaming fast path must never drift from the reference satisfied_by."""

    def test_predicate_matches_satisfied_by_on_fuzz(self) -> None:
        import random

        # lower, upper, digit, special, space, unicode lower/digit, caseless letter, astral emoji
        alphabet = "abcXYZ019!@_ eé5٣あ\U0001f600"
        rng = random.Random(1234)
        policies = [parse_policy(s) for s in ("8:uld", "8:ulds", "8:3of4", "10:2of4", "12", "6:ud")]
        cases = [""] + [
            "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 14))) for _ in range(4000)
        ]
        for pol in policies:
            keep = pol.predicate()
            for c in cases:
                assert keep(c) == pol.satisfied_by(c), (pol.label, repr(c))

    def test_filter_stream_keeps_only_compliant_and_preserves_order(self) -> None:
        pol = parse_policy("8:uld")
        lines = ["Summer2024!\n", "summer\n", "Winter2023\n", "short1A\n", "Password12\n"]
        kept = list(filter_stream(lines, pol))
        # order preserved, newlines intact
        assert kept == ["Summer2024!\n", "Winter2023\n", "Password12\n"]

    def test_filter_stream_decodes_hex_wrapped_candidates(self) -> None:
        # hashcat emits $HEX[...] for candidates with bytes it will not print raw, and decodes it
        # downstream. The policy must be judged on the decoded candidate, not the literal $HEX text.
        pol = parse_policy("8:uld")
        compliant = "Abcdeé123"  # 9 chars, upper+lower(incl. e-acute)+digit: satisfies 8:uld
        hexline = "$HEX[" + compliant.encode("utf-8").hex() + "]\n"
        tooshort = "$HEX[" + b"12345\x1b".hex() + "]\n"  # decodes to 6 chars, 2 classes
        binary = "$HEX[ff]\n"  # not valid UTF-8: kept, never dropped

        kept = list(filter_stream([hexline, tooshort, binary], pol))

        assert hexline in kept  # compliant decoded candidate is kept
        assert tooshort not in kept  # decoded candidate violates the policy, so dropped
        assert binary in kept  # undecodable binary cannot be proven to violate: kept (zero-loss)

    def test_filter_stream_is_zero_loss_vs_satisfied_by(self) -> None:
        pol = parse_policy("8:3of4")
        lines = [f"cand{i}X9!\n" if i % 2 else f"no{i}\n" for i in range(50)]
        kept = set(filter_stream(lines, pol))
        expected = {ln for ln in lines if pol.satisfied_by(ln.rstrip("\n"))}
        assert kept == expected


class TestPruneFilterCommand:
    def test_prune_filter_keeps_compliant_and_is_quiet(self) -> None:
        from smartcrack.cli import app

        stdin = "Summer2024!\nsummer\nWinter2023\nab\nPassword12\n"
        result = CliRunner().invoke(app, ["prune-filter", "--policy", "8:uld"], input=stdin)
        assert result.exit_code == 0, result.stdout
        # stdout is exactly the compliant candidates, nothing else (no banner).
        assert result.stdout == "Summer2024!\nWinter2023\nPassword12\n"

    def test_prune_filter_rejects_bad_policy(self) -> None:
        from smartcrack.cli import app

        result = CliRunner().invoke(app, ["prune-filter", "--policy", "8:zzz"], input="x\n")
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
