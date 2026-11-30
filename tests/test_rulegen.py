"""Tests for the crack-to-rules synthesiser (smartcrack.rulegen).

The load-bearing property is the round trip: a rule synthesised from a crack, applied by
hashcat's own rule engine to the crack's base word, must reproduce the crack. That is what makes
the artifact a real hashcat attack and not a Python approximation of one.
"""

from __future__ import annotations

from pathlib import Path

from smartcrack.learning import PasswordShape, infer_shape
from smartcrack.plugins.rule_parser import apply_hashcat_rule, parse_rule_file
from smartcrack.rulegen import (
    RankedRule,
    shape_to_rule,
    synthesise_masks,
    synthesise_rules,
    write_rule_file,
)


class TestShapeToRule:
    def test_capitalised_year_suffix_compiles_to_one_rule(self) -> None:
        shape = infer_shape("Summer2024!")
        assert shape is not None
        assert shape_to_rule(shape) == "c$2$0$2$4$!"

    def test_separator_is_appended_character_by_character(self) -> None:
        shape = infer_shape("daniel_1990")
        assert shape is not None
        assert shape_to_rule(shape) == "l$_$1$9$9$0"

    def test_mixed_case_with_no_tail_has_no_transform(self) -> None:
        assert shape_to_rule(PasswordShape("mixed", "", "", "")) is None

    def test_unsafe_whitespace_character_is_refused(self) -> None:
        assert shape_to_rule(PasswordShape("lower", " ", "12", "")) is None

    def test_pure_case_change_is_a_real_rule(self) -> None:
        assert shape_to_rule(PasswordShape("capitalize", "", "", "")) == "c"


class TestRoundTrip:
    def _base(self, plaintext: str) -> str:
        i = 0
        while i < len(plaintext) and plaintext[i].isalpha():
            i += 1
        return plaintext[:i].lower()

    def test_rule_applied_to_lowercase_base_reproduces_the_crack(self) -> None:
        # The base wordlist holds lowercase words; the rule must rebuild the exact crack.
        for crack in ("Winter2024!", "daniel_1990", "SUMMER99", "london#1", "arsenal123"):
            shape = infer_shape(crack)
            assert shape is not None
            rule = shape_to_rule(shape)
            assert rule is not None, crack
            assert apply_hashcat_rule(rule, self._base(crack)) == crack


class TestSynthesiseRules:
    def test_shared_shape_outranks_a_one_off(self) -> None:
        ranked = synthesise_rules(["Summer2024!", "Winter2024!", "monkey1"])
        assert ranked[0] == RankedRule("c$2$0$2$4$!", 2)
        assert RankedRule("l$1", 1) in ranked

    def test_top_k_is_an_exact_prefix(self) -> None:
        cracks = ["Summer2024!", "Winter2024!", "Spring2024!", "monkey1", "dragon12"]
        full = synthesise_rules(cracks)
        assert synthesise_rules(cracks, top_k=2) == full[:2]

    def test_unreadable_cracks_are_skipped_not_fatal(self) -> None:
        # A leading digit and a mid-string letter run are not a single leading-base shape.
        ranked = synthesise_rules(["12345", "ab12cd", "Autumn2024!"])
        assert ranked == [RankedRule("c$2$0$2$4$!", 1)]


class TestSynthesiseMasks:
    def test_common_digit_tail_length_becomes_a_mask(self) -> None:
        masks = synthesise_masks(["Summer2024!", "Winter2024!", "bob12"])
        assert masks[0] == ("?d?d?d?d", 2)
        assert ("?d?d", 1) in masks


class TestWriteRuleFile:
    def test_file_is_hashcat_readable_and_ordered(self, tmp_path: Path) -> None:
        ranked = synthesise_rules(["Summer2024!", "Winter2024!", "monkey1"])
        path = tmp_path / "org.rule"
        n = write_rule_file(path, ranked, source="unit test")
        assert n == len(ranked)
        # parse_rule_file drops the # comment header and returns the rules in order.
        parsed = parse_rule_file(path)
        assert parsed == [r.rule for r in ranked]
        assert parsed[0] == "c$2$0$2$4$!"
