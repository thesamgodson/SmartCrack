"""The contestants: each turns a target into an ordered guess stream.

Every contestant is a named function ``(case, cap) -> Iterable[str]`` that yields candidate
guesses most-promising-first. The benchmark then measures how far down each stream the real
password sits (bench.metric). Keeping them all as in-process streams is what makes hit@N a
fair, deterministic comparison of candidate *order* rather than of GPU speed.

Two of SmartCrack's own arms double as the sharpest control there is: the same ranker fed the
full LLM cultural expansion vs fed only the mechanical profile. The gap between them is the
cultural edge, measured without any external baseline to argue about.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path

from smartcrack.bench.dataset import BenchCase
from smartcrack.knowledge_expander import _fallback_expand, expand_profile
from smartcrack.models import ExpandedProfile, LLMConfig, TargetProfile
from smartcrack.ranking import ranked_candidates
from smartcrack.rules import THOROUGH_RULES, Rule, rule_candidates
from smartcrack.wordlist import file_candidates, resolve_wordlist

# A contestant yields guesses for one case, most-promising-first, up to roughly ``cap`` of them.
StreamFn = Callable[[BenchCase, int], Iterable[str]]
Expander = Callable[[TargetProfile], ExpandedProfile]


@dataclass(frozen=True)
class Contestant:
    """A named guess-stream producer, plus whether it uses the target profile at all."""

    name: str
    stream: StreamFn
    targeted: bool  # True if it uses the profile; False for an untargeted dictionary attack


# --------------------------------------------------------------------------- expanders


def mechanical_expander(profile: TargetProfile) -> ExpandedProfile:
    """Expand with no LLM: names, dates and stated keywords only. The ablation baseline."""
    return _fallback_expand(profile)


def llm_expander(llm_config: LLMConfig, cache_dir: Path | None = None) -> Expander:
    """Expand via the LLM cultural word map (cached). This is the thing the benchmark tests."""

    def _expand(profile: TargetProfile) -> ExpandedProfile:
        return expand_profile(profile, llm_config, cache_dir=cache_dir)

    return _expand


# --------------------------------------------------------------------------- contestants


def smartcrack(expander: Expander, *, name: str) -> Contestant:
    """SmartCrack's ranked engine over a chosen expander (LLM cultural or mechanical)."""

    def _stream(case: BenchCase, cap: int) -> Iterable[str]:
        expanded = expander(case.profile)
        return ranked_candidates(expanded, limit=cap, include_tail=False)

    return Contestant(name=name, stream=_stream, targeted=True)


def dictionary_rules(
    wordlist_path: str | Path | None = None,
    rules: tuple[Rule, ...] = THOROUGH_RULES,
    *,
    name: str = "dict+rules",
) -> Contestant:
    """A breach wordlist run through a hashcat-style rule set: the real untargeted baseline.

    This is what a red-teamer actually runs first. The bundled 100K.txt is a real
    frequency-ordered breach list, so the order is a genuine attacker's order, not a strawman.
    The profile is ignored, by design: the point is to see what a strong generic attack clears
    before any cultural expansion is credited.
    """
    resolved = resolve_wordlist(Path(wordlist_path) if wordlist_path else Path("100K.txt"))

    def _stream(case: BenchCase, cap: int) -> Iterable[str]:
        return rule_candidates(file_candidates(resolved), rules)

    return Contestant(name=name, stream=_stream, targeted=False)
