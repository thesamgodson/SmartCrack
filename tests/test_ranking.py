"""Tests for probability-ordered candidate generation."""

from __future__ import annotations

from smartcrack.expanded_combo import generate_from_expanded
from smartcrack.models import CategoryWeights, ExpandedProfile, MutationProfile
from smartcrack.ranking import ranked_candidates


def _sample() -> ExpandedProfile:
    return ExpandedProfile(
        names=("johnny", "john"),
        nicknames=("jboy",),
        dates=("1990",),
        keywords_direct=("arsenal", "football"),
        keywords_cultural=("gunners", "highbury", "henry", "coyg"),
        keywords_generational=("pokemon",),
        locale_slang=("lad", "mate"),
        phonetic_variants=("arsnl",),
        related_numbers=("14", "42", "49"),
        mutation_profile=MutationProfile(
            leet_likelihood="medium",
            separator_preference=("", "_", "."),
            capitalization_style="capitalize",
            typical_length_range=(8, 14),
            suffix_patterns=("!", "90"),
        ),
        high_confidence_seeds=("Johnny1990", "Arsenal90", "JohnnyArsenal"),
    )


def test_seeds_come_first() -> None:
    gen = ranked_candidates(_sample())
    assert [next(gen) for _ in range(3)] == ["Johnny1990", "Arsenal90", "JohnnyArsenal"]


def test_realistic_password_ranks_far_ahead_of_its_exhaustive_position() -> None:
    profile = _sample()
    # Capitalised keyword + birth year + "!" is one of the most common real shapes.
    target = "Arsenal1990!"

    ranked = list(ranked_candidates(profile))
    exhaustive = list(generate_from_expanded(profile))
    assert target in ranked and target in exhaustive

    ranked_pos = ranked.index(target)
    exhaustive_pos = exhaustive.index(target)
    assert ranked_pos < 50, f"common password at guess {ranked_pos}, expected near the top"
    assert ranked_pos < exhaustive_pos // 100, (
        f"ranking barely helped: {ranked_pos} vs {exhaustive_pos}"
    )


def test_birth_year_beats_noise_number() -> None:
    ranked = list(ranked_candidates(_sample()))
    # arsenal + birth year should be tried before arsenal + a bare related number
    assert ranked.index("arsenal1990") < ranked.index("arsenal49")


def test_no_coverage_lost() -> None:
    profile = _sample()
    exhaustive = set(generate_from_expanded(profile))
    ranked = set(ranked_candidates(profile))
    missing = exhaustive - ranked
    assert not missing, f"ranking dropped {len(missing)} candidates the engine could reach"


def test_no_duplicates_yielded() -> None:
    out = list(ranked_candidates(_sample()))
    assert len(out) == len(set(out))


def test_include_tail_false_caps_output_and_drops_tail() -> None:
    profile = _sample()
    full = list(ranked_candidates(profile))
    capped = list(ranked_candidates(profile, limit=20, include_tail=False))
    # No exhaustive tail, so the capped set is a small slice of the full run.
    assert len(capped) < len(full)
    # Every capped candidate is one the full run also yields (same ordering, just shorter).
    assert capped == full[: len(capped)]


def test_smaller_limit_is_an_exact_prefix_of_a_larger_one() -> None:
    # The bounded top-K heap keeps the same best shapes, only fewer of them, so a tight cap
    # must yield an exact prefix of a looser cap and of the uncapped ranking.
    profile = _sample()
    full = list(ranked_candidates(profile, limit=10_000, include_tail=False))
    mid = list(ranked_candidates(profile, limit=40, include_tail=False))
    small = list(ranked_candidates(profile, limit=15, include_tail=False))

    assert small == mid[: len(small)]
    assert mid == full[: len(mid)]
    assert len(small) < len(mid) < len(full)


def test_ranked_output_never_exceeds_the_cap() -> None:
    # The ranked set holds at most ``limit`` candidates; the LLM seeds lead the output and
    # are counted on top of that cap.
    profile = _sample()
    seeds = len(profile.high_confidence_seeds)
    capped = list(ranked_candidates(profile, limit=15, include_tail=False))

    assert len(capped) <= seeds + 15


def test_export_yields_the_full_cap_despite_seed_and_shape_collisions() -> None:
    # Regression: the three seeds in _sample() are all also generated shapes (Johnny1990,
    # Arsenal90, JohnnyArsenal), and the grammar reaches many strings by more than one shape.
    # Dedup must happen before the cap, so a seed or a repeated shape never costs a top-N slot:
    # the export yields every seed plus a full `limit` distinct ranked guesses.
    profile = _sample()
    seeds = profile.high_confidence_seeds
    assert all(s in set(generate_from_expanded(profile)) for s in seeds)  # seeds collide

    limit = 50
    out = list(ranked_candidates(profile, limit=limit, include_tail=False))
    assert len(out) == len(seeds) + limit
    assert len(out) == len(set(out))  # still no duplicates
    ranked = [c for c in out if c not in seeds]
    assert len(ranked) == limit


def test_write_ranked_wordlist_writes_top_n(tmp_path) -> None:
    from smartcrack.ranking import write_ranked_wordlist

    out = tmp_path / "wordlist.txt"
    count = write_ranked_wordlist(_sample(), str(out), limit=50)
    lines = out.read_text(encoding="utf-8").splitlines()
    assert count == len(lines)
    assert count > 0
    # The LLM's own seeds lead the file.
    assert lines[0] == "Johnny1990"
    # No blank lines, no duplicates.
    assert all(lines)
    assert len(lines) == len(set(lines))


def test_no_suffix_beats_suffix_for_same_base() -> None:
    # Adding a suffix can only make a candidate rarer, so "Arsenal1990" ranks before any
    # "Arsenal1990<suffix>". A suffix shape must never outrank the same base without it.
    ranked = list(ranked_candidates(_sample()))
    base = ranked.index("Arsenal1990")
    for suffix in ("!", "123", "1"):
        candidate = f"Arsenal1990{suffix}"
        if candidate in ranked:
            assert base < ranked.index(candidate), f"{candidate} outranked its own base"


def _two_categories(names_w: float, cultural_w: float) -> ExpandedProfile:
    # Two tokens of equal length, one a name and one a cultural keyword, so only the
    # category weight separates them. Lowercase forms carry the same case weight, so their
    # order isolates names_w vs cultural_w.
    return ExpandedProfile(
        names=("alphaaa",),
        keywords_cultural=("betabbb",),
        category_weights=CategoryWeights(names=names_w, keywords_cultural=cultural_w),
    )


def test_category_weights_drive_token_order() -> None:
    # The LLM's per-category confidence (carried as CategoryWeights) decides which category
    # is tried first, replacing the fixed hand-set prior.
    name_first = list(ranked_candidates(_two_categories(3.0, 0.1)))
    assert name_first.index("alphaaa") < name_first.index("betabbb")

    cultural_first = list(ranked_candidates(_two_categories(0.1, 3.0)))
    assert cultural_first.index("betabbb") < cultural_first.index("alphaaa")


def test_default_category_weights_keep_the_hand_set_priors() -> None:
    # An ExpandedProfile built without weights must rank exactly as before: names (3.0)
    # ahead of a cultural keyword (2.0) of the same shape.
    default = _two_categories(CategoryWeights().names, CategoryWeights().keywords_cultural)
    ranked = list(ranked_candidates(default))
    assert ranked.index("alphaaa") < ranked.index("betabbb")


def test_plain_concatenation_beats_separator_for_same_base() -> None:
    # "arsenal1990" is more common than "arsenal_1990"; the separator form must not win.
    ranked = list(ranked_candidates(_sample()))
    for cased in ("Arsenal1990", "arsenal1990"):
        if cased in ranked:
            plain = ranked.index(cased)
            sep = f"{cased[:-4]}_{cased[-4:]}"
            if sep in ranked:
                assert plain < ranked.index(sep), f"{sep} outranked plain {cased}"
