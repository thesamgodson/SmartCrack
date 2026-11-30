"""Tests for the effectiveness benchmark harness."""

from __future__ import annotations

from smartcrack.bench.contestants import (
    Contestant,
    dictionary_rules,
    mechanical_expander,
    smartcrack,
)
from smartcrack.bench.dataset import BenchCase, load_cases, parse_case
from smartcrack.bench.metric import guesses_to_crack, hit_at_n, hit_curve
from smartcrack.models import ExpandedProfile, TargetProfile


class TestDataset:
    def test_parse_case_builds_profile_and_tuples(self) -> None:
        case = parse_case(
            {
                "password": "Arsenal1990!",
                "label": "vol-07",
                "profile": {
                    "first_name": "Daniel",
                    "birthdate": "1990-05-02",
                    "keywords": ["arsenal", "football"],
                    "special_numbers": "10, 49",
                },
            }
        )
        assert case.password == "Arsenal1990!"
        assert case.label == "vol-07"
        assert case.profile.first_name == "Daniel"
        assert case.profile.keywords == ("arsenal", "football")
        assert case.profile.special_numbers == ("10", "49")  # comma string split

    def test_parse_case_requires_password(self) -> None:
        import pytest

        with pytest.raises(ValueError):
            parse_case({"profile": {"first_name": "Daniel"}})

    def test_parse_case_ignores_unknown_profile_keys(self) -> None:
        case = parse_case({"password": "x", "profile": {"first_name": "A", "bogus": 1}})
        assert case.profile == TargetProfile(first_name="A")

    def test_load_cases_skips_blanks_and_comments(self, tmp_path) -> None:
        path = tmp_path / "cases.jsonl"
        path.write_text(
            '# a comment\n'
            '{"password": "p1", "profile": {"first_name": "A"}}\n'
            '\n'
            '{"password": "p2", "profile": {"first_name": "B"}}\n',
            encoding="utf-8",
        )
        cases = load_cases(path)
        assert [c.password for c in cases] == ["p1", "p2"]
        assert all(isinstance(c, BenchCase) for c in cases)


class TestMetric:
    def test_guesses_to_crack_returns_one_based_rank(self) -> None:
        stream = ["alpha", "beta", "target", "gamma"]
        assert guesses_to_crack(stream, "target", cap=100) == 3

    def test_guesses_to_crack_miss_returns_none(self) -> None:
        assert guesses_to_crack(["a", "b"], "target", cap=100) is None

    def test_guesses_to_crack_respects_cap(self) -> None:
        # Password is at rank 3 but the budget is 2, so it counts as not cracked.
        assert guesses_to_crack(["a", "b", "target"], "target", cap=2) is None

    def test_guesses_to_crack_stops_at_cap_on_infinite_stream(self) -> None:
        def forever() -> object:
            while True:
                yield "nope"

        assert guesses_to_crack(forever(), "target", cap=1000) is None

    def test_hit_at_n(self) -> None:
        ranks = [5, 500, None, 50]
        assert hit_at_n(ranks, 100) == 0.5  # ranks 5 and 50 are within 100
        assert hit_at_n(ranks, 1000) == 0.75  # 5, 50, 500
        assert hit_at_n([], 100) == 0.0

    def test_hit_curve_covers_all_thresholds(self) -> None:
        curve = hit_curve([5, 5000])
        assert curve[100] == 0.5
        assert curve[10_000] == 1.0


class TestContestants:
    def _case(self) -> BenchCase:
        return BenchCase(
            password="Arsenal1990!",
            profile=TargetProfile(first_name="Daniel", birthdate="1990-05-02", keywords=("arsenal",)),
        )

    def test_smartcrack_mechanical_cracks_a_profile_password(self) -> None:
        contestant = smartcrack(mechanical_expander, name="sc-mech")
        assert isinstance(contestant, Contestant) and contestant.targeted
        rank = guesses_to_crack(contestant.stream(self._case(), 100_000), "Arsenal1990!", cap=100_000)
        assert rank is not None

    def test_dictionary_rules_cracks_a_breach_password_and_is_untargeted(self) -> None:
        contestant = dictionary_rules()
        assert contestant.targeted is False
        case = BenchCase(password="password", profile=TargetProfile())
        assert guesses_to_crack(contestant.stream(case, 100_000), "password", cap=100_000) is not None

    def test_ablation_cultural_arm_cracks_what_the_mechanical_arm_misses(self) -> None:
        # "highbury" is a cultural token no mechanical expansion of this profile produces.
        case = BenchCase(
            password="Highbury90",
            profile=TargetProfile(first_name="Daniel", birthdate="1990-05-02", keywords=("arsenal",)),
        )

        def cultural(profile: TargetProfile) -> ExpandedProfile:
            return ExpandedProfile(
                names=("daniel",),
                keywords_direct=("arsenal",),
                keywords_cultural=("highbury", "gunners"),
                dates=("1990", "90"),
            )

        full = smartcrack(cultural, name="sc-full")
        mech = smartcrack(mechanical_expander, name="sc-mech")
        full_rank = guesses_to_crack(full.stream(case, 100_000), "Highbury90", cap=100_000)
        mech_rank = guesses_to_crack(mech.stream(case, 100_000), "Highbury90", cap=100_000)
        assert full_rank is not None  # the cultural arm reaches it
        assert mech_rank is None  # the mechanical arm never generates "highbury"


class TestCoverage:
    def test_seed_coverage_classifies_each_token(self) -> None:
        from smartcrack.bench.coverage import GazetteerEntry, seed_coverage

        entry = GazetteerEntry(seed="arsenal", keywords=("arsenal",), tokens=("bergkamp", "henry", "arsenal"))

        def expander(profile):  # produces bergkamp + arsenal, not henry
            return ExpandedProfile(keywords_cultural=("Bergkamp",), keywords_direct=("arsenal",))

        corpus_bases = frozenset({"bergkamp", "henry", "arsenal"})  # alpha bases seen in breaches
        wordlist_set = frozenset({"arsenal"})  # only arsenal is a standalone baseline entry

        cov = seed_coverage(entry, expander, corpus_bases, wordlist_set)
        assert set(cov.produced) == {"bergkamp", "arsenal"}
        assert set(cov.in_wild) == {"bergkamp", "henry", "arsenal"}
        assert set(cov.wordlist_absent) == {"bergkamp", "henry"}
        assert set(cov.recoverable) == {"bergkamp", "henry"}  # used AND wordlist misses them
        assert set(cov.recovered) == {"bergkamp"}  # expansion got bergkamp, not henry

    def test_coverage_report_metrics(self) -> None:
        from smartcrack.bench.coverage import CoverageReport, SeedCoverage

        report = CoverageReport(
            seeds=(
                SeedCoverage(
                    seed="s", tokens=("a", "b", "c", "d"),
                    produced=("a", "b"), in_wild=("a", "b", "c"),
                    wordlist_absent=("b", "c", "d"),
                    recoverable=("b", "c"), recovered=("b",),
                ),
            )
        )
        assert report.total_tokens == 4
        assert report.recall == 0.5  # 2 of 4 produced
        assert report.in_wild_rate == 0.75  # 3 of 4 used
        assert report.edge_recall == 0.5  # recovered 1 of 2 recoverable

    def test_load_gazetteer_reads_shipped_fixture(self) -> None:
        from smartcrack.bench.coverage import load_gazetteer

        gaz = load_gazetteer()
        seeds = {e.seed for e in gaz}
        assert "arsenal-fc" in seeds
        arsenal = next(e for e in gaz if e.seed == "arsenal-fc")
        assert "bergkamp" in arsenal.tokens
        assert all(t == t.lower() for e in gaz for t in e.tokens)  # tokens normalised

    def test_run_coverage_end_to_end_with_stub(self, tmp_path) -> None:
        from smartcrack.bench.coverage import GazetteerEntry, run_coverage

        wl = tmp_path / "wl.txt"
        wl.write_text("arsenal\nbergkamp99\n", encoding="utf-8")  # arsenal standalone; bergkamp only embedded
        gaz = (GazetteerEntry(seed="arsenal", keywords=("arsenal",), tokens=("bergkamp", "arsenal")),)

        def expander(profile):
            return ExpandedProfile(keywords_cultural=("bergkamp",), keywords_direct=("arsenal",))

        report = run_coverage(gaz, expander, wordlist_path=str(wl))
        cov = report.seeds[0]
        assert "bergkamp" in cov.in_wild  # substring of bergkamp99
        assert "bergkamp" in cov.wordlist_absent  # not a standalone line
        assert "arsenal" not in cov.wordlist_absent  # is a standalone line
        assert set(cov.recovered) == {"bergkamp"}
        assert report.edge_recall == 1.0


class TestRecoverableBand:
    def test_band_is_bases_used_in_wild_but_not_standalone(self, tmp_path) -> None:
        from smartcrack.bench.coverage import recoverable_band

        wl = tmp_path / "wl.txt"
        # arsenal is standalone (reachable); bergkamp appears only embedded (recoverable),
        # across two distinct passwords; henry appears once.
        wl.write_text("arsenal\nbergkamp99\nbergkamp10\nhenry7\n", encoding="utf-8")

        rb = recoverable_band(wordlist_path=str(wl))
        band = dict(rb.tokens)
        assert band.get("bergkamp") == 2  # two distinct passwords
        assert band.get("henry") == 1
        assert "arsenal" not in band  # standalone entry: reachable, not recoverable
        # the strong slice drops the one-off henry and keeps bergkamp
        assert dict(rb.strong(min_len=5, min_docs=2)) == {"bergkamp": 2}


class TestAlphaBases:
    def test_alpha_bases_are_maximal_runs_not_substrings(self) -> None:
        from smartcrack.bench.coverage import alpha_bases

        # "saka" must NOT be found inside "osaka"; the base is the whole run "osaka".
        assert alpha_bases("osaka123") == {"osaka"}
        assert "saka" not in alpha_bases("osaka123")
        # digits split runs; "arsenal" is the base of "arsenal1990".
        assert alpha_bases("arsenal1990!") == {"arsenal"}
        # short runs (< 3) are ignored.
        assert alpha_bases("x7y8ab9cde") == {"cde"}


class TestBenchCLI:
    def test_coverage_command_runs_offline(self) -> None:
        from typer.testing import CliRunner

        from smartcrack.cli import app

        result = CliRunner().invoke(app, ["bench", "coverage"])
        assert result.exit_code == 0
        assert "edge-recall" in result.stdout

    def test_band_command_runs_offline(self) -> None:
        from typer.testing import CliRunner

        from smartcrack.cli import app

        result = CliRunner().invoke(app, ["bench", "band"])
        assert result.exit_code == 0
        assert "recoverable" in result.stdout

    def test_ablation_command_runs_on_smoke_fixture(self) -> None:
        from pathlib import Path

        from typer.testing import CliRunner

        from smartcrack.bench.coverage import _FIXTURES
        from smartcrack.cli import app

        smoke = _FIXTURES / "smoke.jsonl"
        result = CliRunner().invoke(app, ["bench", "ablation", "-d", str(smoke)])
        assert result.exit_code == 0
        assert "sc-cultural" in result.stdout
        assert "breach-residual" in result.stdout
