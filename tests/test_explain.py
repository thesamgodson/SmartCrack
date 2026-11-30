"""Tests for the cracked-password explainer (smartcrack.explain): base attribution and mangle."""

from __future__ import annotations

from smartcrack.explain import explain_crack, render_explanation
from smartcrack.models import ExpandedProfile


class TestExplainCrack:
    def test_attributes_base_to_a_profile_category(self) -> None:
        expanded = ExpandedProfile(names=("emma",))
        expl = explain_crack("emma2015!", expanded=expanded)
        assert expl.base == "emma"
        assert expl.base_source == "target name"
        assert expl.shape is not None
        assert "number '2015'" in expl.mangle_summary
        assert "suffix '!'" in expl.mangle_summary

    def test_cultural_reference_attribution_and_case(self) -> None:
        expanded = ExpandedProfile(keywords_cultural=("gunners",))
        expl = explain_crack("Gunners123", expanded=expanded)
        assert expl.base == "Gunners"
        assert expl.base_source == "cultural reference"
        assert "capitalised" in expl.mangle_summary

    def test_most_personal_category_wins_when_a_token_is_in_several(self) -> None:
        expanded = ExpandedProfile(names=("gunner",), keywords_cultural=("gunner",))
        assert explain_crack("gunner1", expanded=expanded).base_source == "target name"

    def test_falls_back_to_the_breach_wordlist(self) -> None:
        expl = explain_crack("password123", wordlist_set=frozenset({"password"}))
        assert expl.base == "password"
        assert expl.base_source == "breach wordlist"

    def test_unknown_source_when_nothing_matches(self) -> None:
        assert explain_crack("zymurgy99").base_source == "unknown source"

    def test_non_single_token_is_reported_not_crashed(self) -> None:
        expl = explain_crack("liverpool_fc")
        assert expl.base is None
        assert "not recognised" in expl.headline

    def test_render_explanation_text(self) -> None:
        text = render_explanation(explain_crack("emma2015!", expanded=ExpandedProfile(names=("emma",))))
        assert "base     : emma  (target name)" in text
        assert "mangle   :" in text
