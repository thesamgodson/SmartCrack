"""Probability-ordered candidate generation: yield the likeliest guesses first.

SmartCrack's expanded generator is a probabilistic grammar in disguise: every candidate
is a template of token, separator, number, suffix, case and leet. The exhaustive generator
emits those in a fixed phase order with no sense of likelihood, so the real password often
sits behind millions of less likely guesses. Guesses-to-crack is the metric that decides an
offensive run, so this module scores each candidate from the signals already on the expanded
profile and yields the highest-scoring first.

It builds the high-value shapes (a token, a token with a number, a token with a number and a
suffix, two tokens, light leet) with the score computed inline, dedups each to its best score,
selects the top ``limit`` through a limit-sized heap (so the full scored set is never sorted),
emits them highest-score-first, then chains the full exhaustive generator for the long tail,
so ordering improves without losing anything the engine could already reach.

The weights are priors, not measured probabilities. The ordering they produce is the point;
the effectiveness benchmark (see docs/direction-2026-11.md, item 7) calibrates the numbers.
"""

from __future__ import annotations

import heapq
from collections.abc import Iterator

from smartcrack.expanded_combo import (
    _ALL_SEPARATORS,
    _explode_numbers,
    _selective_leet_variants,
    generate_from_expanded,
)
from smartcrack.models import ExpandedProfile
from smartcrack.password_patterns import year_range_numbers

# Shape priors: how common each password structure is in real breaches. Adding a component
# can only make a candidate rarer, so a suffix shape scores below the same base without it:
# "Daniel1990" is more common than "Daniel1990!" (base plus digits is the single most common
# real shape; base plus digits plus a special follows it). The per-component suffix weight is
# at most 1.0, so a suffix shape plus its weight stays below _SHAPE_TOKEN_NUMBER.
_SHAPE_TOKEN = 0.0
_SHAPE_TOKEN_SUFFIX = 1.0
_SHAPE_TWO_TOKEN = 1.0
_SHAPE_TOKEN_NUMBER_SUFFIX = 1.5
_SHAPE_TWO_TOKEN_NUMBER = 1.5
# A separator is rarer than plain concatenation ("daniel1990" beats "daniel_1990"), so even
# the best separator weight (up to 0.8) must not lift this past _SHAPE_TOKEN_NUMBER.
_SHAPE_TOKEN_SEP_NUMBER = 2.0
_SHAPE_TOKEN_NUMBER = 3.0

# Token-class weights (how likely each kind of token is this target's password base) live on
# ExpandedProfile.category_weights: the LLM sets them per person, falling back to the hand-set
# priors that are the CategoryWeights defaults (see models.CategoryWeights).

_MIN_LEN = 4


def ranked_candidates(
    expanded: ExpandedProfile, limit: int = 200_000, include_tail: bool = True
) -> Iterator[str]:
    """Yield candidates most-likely-first.

    With ``include_tail`` (the default), the exhaustive generator follows the ranked set so
    nothing the engine can reach is lost, for a full local run. With ``include_tail=False``
    the output stops after the ranked top-N, which is what an export to hashcat wants: the
    best N guesses, no long tail.
    """
    mp = expanded.mutation_profile
    seen: set[str] = set()

    def _fresh(candidate: str) -> bool:
        if candidate and candidate not in seen:
            seen.add(candidate)
            return True
        return False

    # The LLM's own best guesses come first, by construction.
    for seed in expanded.high_confidence_seeds:
        if _fresh(seed):
            yield seed

    cw = expanded.category_weights
    classed: list[tuple[str, float]] = (
        [(t, cw.names) for t in expanded.names]
        + [(t, cw.nicknames) for t in expanded.nicknames + expanded.phonetic_variants]
        + [(t, cw.keywords_direct) for t in expanded.keywords_direct]
        + [(t, cw.keywords_cultural) for t in expanded.keywords_cultural]
        + [(t, cw.keywords_generational) for t in expanded.keywords_generational]
        + [(t, cw.locale_slang) for t in expanded.locale_slang]
    )

    number_weight = _number_weights(expanded)
    sep_weight = _separator_weights(mp.separator_preference or ())
    suffix_weight = _suffix_weights(mp.suffix_patterns)
    lo, hi = mp.typical_length_range or (0, 999)
    leet_penalty = -0.5 if mp.leet_likelihood == "high" else -2.0

    def _len_bonus(candidate: str) -> float:
        return 1.0 if lo <= len(candidate) <= hi else 0.0

    # Dedup each candidate to its best score as it is generated: a string the grammar reaches
    # by several shapes, or one already emitted above as a high-confidence seed, must cost at
    # most one slot in the top-N, or the capped export would return fewer than ``limit`` unique
    # guesses and silently drop real candidates. ``best`` holds the distinct candidate set the
    # grammar builds (deduped, far smaller than the exhaustive tail, never the 82M dump).
    best: dict[str, float] = {}

    def _add(score: float, candidate: str) -> None:
        if len(candidate) < _MIN_LEN or candidate in seen:
            return  # too short, or already yielded as a high-confidence seed
        value = score + _len_bonus(candidate)
        current = best.get(candidate)
        if current is None or value > current:
            best[candidate] = value

    for token, token_weight in classed:
        for variant, case_weight in _case_variants_weighted(token, mp.capitalization_style or ""):
            base = token_weight + case_weight
            _add(base + _SHAPE_TOKEN, variant)
            for suffix, suf_w in suffix_weight.items():
                _add(base + _SHAPE_TOKEN_SUFFIX + suf_w, f"{variant}{suffix}")
            for number, num_w in number_weight.items():
                _add(base + _SHAPE_TOKEN_NUMBER + num_w, f"{variant}{number}")
                for suffix, suf_w in suffix_weight.items():
                    _add(
                        base + _SHAPE_TOKEN_NUMBER_SUFFIX + num_w + suf_w,
                        f"{variant}{number}{suffix}",
                    )
                for sep, sep_w in sep_weight.items():
                    if sep:
                        _add(base + _SHAPE_TOKEN_SEP_NUMBER + num_w + sep_w, f"{variant}{sep}{number}")

    paired = (
        [(k, cw.keywords_direct) for k in expanded.keywords_direct]
        + [(k, cw.keywords_cultural) for k in expanded.keywords_cultural]
    )
    for name in expanded.names:
        for nv, ncw in _case_variants_weighted(name, mp.capitalization_style or ""):
            for keyword, kw in paired:
                for kv, kcw in _case_variants_weighted(keyword, mp.capitalization_style or ""):
                    pair = f"{nv}{kv}"
                    _add(_SHAPE_TWO_TOKEN + ncw + kw + 0.5 * kcw, pair)
                    for number, num_w in number_weight.items():
                        _add(
                            _SHAPE_TWO_TOKEN_NUMBER + ncw + kw + num_w,
                            f"{pair}{number}",
                        )

    for token in expanded.keywords_direct:
        for leet in _selective_leet_variants(token):
            _add(cw.keywords_direct + leet_penalty, leet)
            for number, num_w in number_weight.items():
                _add(
                    cw.keywords_direct + _SHAPE_TOKEN_NUMBER + leet_penalty + num_w,
                    f"{leet}{number}",
                )

    # Select the top ``limit`` distinct candidates highest-score-first through heapq.nlargest,
    # which keeps only a limit-sized heap internally, so the full scored set is never sorted.
    # Ties break on the candidate string, so the order is fully determined by the profile and a
    # smaller ``limit`` yields an exact prefix of a larger one. Every entry here is distinct and
    # not a seed, so each is fresh; _fresh also records it so the tail can dedup against it.
    for _, candidate in heapq.nlargest(limit, ((value, cand) for cand, value in best.items())):
        if _fresh(candidate):
            yield candidate

    # Long tail: everything the exhaustive engine reaches, deduped against the ranked set.
    if include_tail:
        for candidate in generate_from_expanded(expanded):
            if _fresh(candidate):
                yield candidate


def write_ranked_wordlist(
    expanded: ExpandedProfile, path: str, limit: int = 100_000
) -> int:
    """Write the top-N ranked candidates to a wordlist file for hashcat, newest line last.

    Returns the number of candidates written. No exhaustive tail: the file is the best N
    guesses the profile yields, so hashcat runs the cultural set on the GPU and stops.
    """
    count = 0
    with open(path, "w", encoding="utf-8") as handle:
        for candidate in ranked_candidates(expanded, limit=limit, include_tail=False):
            handle.write(candidate + "\n")
            count += 1
    return count


def _number_weights(expanded: ExpandedProfile) -> dict[str, float]:
    """Weight each number by its rank (years first), with a bonus for the birth year."""
    birth_year: int | None = None
    for d in expanded.dates:
        if len(d) == 4 and d.isdigit():
            birth_year = int(d)
            break
    raw = expanded.dates + expanded.related_numbers
    numeric = tuple(d for d in raw if d.isdigit() or len(d) < 3)
    numbers = _explode_numbers(numeric + year_range_numbers(birth_year))
    n = len(numbers)
    weights = {num: (2.0 * (1 - i / n) if n else 0.0) for i, num in enumerate(numbers)}
    if birth_year is not None and str(birth_year) in weights:
        weights[str(birth_year)] += 1.0
    return weights


def _separator_weights(preference: tuple[str, ...]) -> dict[str, float]:
    """No separator is the most common; the profile's preferred ones rank next."""
    weights: dict[str, float] = {"": 1.0}
    for i, sep in enumerate(preference):
        weights.setdefault(sep, 0.8 - 0.1 * i)
    for sep in _ALL_SEPARATORS:
        weights.setdefault(sep, -0.2 if sep in ("@", "#") else 0.0)
    return weights


def _suffix_weights(patterns: tuple[str, ...]) -> dict[str, float]:
    weights = {s: 1.0 - 0.1 * i for i, s in enumerate(patterns)}
    weights.setdefault("!", 1.0)
    return weights


def _case_variants_weighted(token: str, style: str) -> list[tuple[str, float]]:
    """Case variants with a weight; the profile's capitalisation style scores highest."""
    lower = token.lower()
    cap = token.capitalize()
    upper = token.upper()
    out: list[tuple[str, float]] = [(lower, 0.6 if style == "lower" else 0.5)]
    if cap != lower:
        out.append((cap, 1.0 if style == "capitalize" else 0.8))
    if upper != lower and upper != cap:
        out.append((upper, 1.0 if style == "upper" else 0.1))
    return out
