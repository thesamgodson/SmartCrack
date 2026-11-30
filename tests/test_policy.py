"""Tests for the v2 proof harness (smartcrack.bench.policy) and the compile / bench-policy CLIs.

The policy experiment is validated as a MECHANISM on a tiny constructed org: when an org shares a
habit a stock rule set lacks, org-trained rules crack the held-out passwords the stock set cannot.
It is not a population claim; the real-corpus number lives in bench/RESULTS.md.
"""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from smartcrack.bench.policy import (
    base_wordlist,
    passes_complexity_policy,
    run_policy_experiment,
)

_BASES = (
    "winter", "summer", "spring", "autumn", "london", "arsenal",
    "monday", "friday", "august", "sunset", "orange", "silver",
)


class TestCorpusHelpers:
    def test_complexity_policy_needs_all_four_classes_and_length(self) -> None:
        assert passes_complexity_policy("Summer2024!")
        assert not passes_complexity_policy("summer2024")  # no upper, no special
        assert not passes_complexity_policy("Ab1!")  # too short

    def test_base_wordlist_takes_alpha_words_in_order_deduped(self) -> None:
        base = base_wordlist(["summer", "Summer", "pass123", "winter", "winter"], size=10)
        assert base == ["summer", "winter"]


class TestPolicyExperiment:
    def test_org_rules_beat_a_stock_set_that_lacks_the_habit(self) -> None:
        # The org habit is Capitalize + 2024 + '!'; the stock set does not encode it.
        org = [b.capitalize() + "2024!" for b in _BASES]
        stock = ["$1", "c$1", "l", "u"]
        exp = run_policy_experiment(org, stock, list(_BASES), budget=100_000, seed=0)

        assert exp.org.cracked == exp.test_size  # every held-out org password falls
        assert exp.baseline.cracked == 0
        assert exp.unique_to_org == exp.test_size
        assert exp.overlap_median_baseline is None  # nothing in common to compare

    def test_same_seed_is_deterministic(self) -> None:
        org = [b.capitalize() + "99#" for b in _BASES]
        stock = ["$1", "c$1"]
        a = run_policy_experiment(org, stock, list(_BASES), budget=50_000, seed=3)
        b = run_policy_experiment(org, stock, list(_BASES), budget=50_000, seed=3)
        assert a == b


class TestCompileCommand:
    def test_compile_writes_a_ranked_rule_file_and_command_block(self, tmp_path: Path) -> None:
        from smartcrack.cli import app

        cracked = tmp_path / "cracked.txt"
        cracked.write_text("Summer2024!\nWinter2024!\nmonkey1\n", encoding="utf-8")
        rules_out = tmp_path / "org.rule"

        result = CliRunner().invoke(
            app,
            [
                "compile", "--cracked", str(cracked),
                "--rules-out", str(rules_out),
                "--masks-out", str(tmp_path / "org.hcmask"),
                "--tokens-out", str(tmp_path / "org_tokens.txt"),
                "--org-tokens", "acme,northstar", "--type", "ntlm", "--authorized",
            ],
        )
        assert result.exit_code == 0, result.stdout
        assert "c$2$0$2$4$!" in rules_out.read_text(encoding="utf-8")
        assert "ranked rules" in result.stdout
        assert "-r " in result.stdout and "--loopback" in result.stdout

    def test_compile_refuses_with_no_cracks(self, tmp_path: Path) -> None:
        from smartcrack.cli import app

        empty = tmp_path / "empty.txt"
        empty.write_text("\n\n", encoding="utf-8")
        result = CliRunner().invoke(app, ["compile", "--cracked", str(empty), "--authorized"])
        assert result.exit_code == 1


class TestBenchPolicyCommand:
    def test_bench_policy_runs_on_a_tiny_corpus(self, tmp_path: Path) -> None:
        from smartcrack.bench.cli import bench_app

        # A corpus of plain alpha base words plus policy-passing passwords sharing one habit.
        lines = list(_BASES) + [b.capitalize() + "2024!" for b in _BASES] * 3
        corpus = tmp_path / "corpus.txt"
        corpus.write_text("\n".join(lines) + "\n", encoding="utf-8")

        result = CliRunner().invoke(
            bench_app,
            [
                "policy", "--corpus", str(corpus),
                "--org-size", "30", "--base-size", "12", "--budget", "100000",
                "--split", "random",
            ],
        )
        assert result.exit_code == 0, result.stdout
        assert "org rules crack" in result.stdout

    def test_bench_policy_difficulty_split_is_the_default(self, tmp_path: Path) -> None:
        from smartcrack.bench.cli import bench_app

        lines = list(_BASES) + [b.capitalize() + "2024!" for b in _BASES] * 3
        corpus = tmp_path / "corpus.txt"
        corpus.write_text("\n".join(lines) + "\n", encoding="utf-8")

        result = CliRunner().invoke(
            bench_app,
            ["policy", "--corpus", str(corpus), "--org-size", "30", "--base-size", "12", "--budget", "100000"],
        )
        assert result.exit_code == 0, result.stdout
        assert "difficulty split" in result.stdout
