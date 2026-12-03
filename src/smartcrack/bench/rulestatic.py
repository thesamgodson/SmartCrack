"""Proof for static ruleset analysis: how many rules a class-specific policy makes provably useless
for a given base wordlist, and that dropping them loses zero in-policy cracks. GPU-free, real data.

The base wordlist here is lowercase alpha words (how an engagement runs a dictionary and lets the
rules add case, digits and symbols), so a policy that requires an uppercase makes every
non-capitalizing rule useless. The zero-loss check reaches the same held-out in-policy targets with
the kept rules as with the full set, so the drop is a pure saving.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from smartcrack.bench.policy import base_wordlist
from smartcrack.bench.prune import _reached
from smartcrack.policyprune import Policy
from smartcrack.rulestatic import analyze_ruleset, wordlist_profiles


@dataclass(frozen=True)
class RuleStaticProof:
    policy: Policy
    base_size: int
    profiles: int
    rules_total: int
    rules_kept: int
    targets: int
    full_cracks: int
    kept_cracks: int

    @property
    def rules_dropped(self) -> int:
        return self.rules_total - self.rules_kept

    @property
    def dropped_fraction(self) -> float:
        return self.rules_dropped / self.rules_total if self.rules_total else 0.0

    @property
    def lost_cracks(self) -> int:
        return self.full_cracks - self.kept_cracks


def run_rulestatic_proof(
    corpus: Sequence[str],
    rules: Sequence[str],
    policy: Policy,
    *,
    base_size: int,
    target_start: int = 200_000,
    target_count: int = 200_000,
) -> RuleStaticProof:
    """Measure the dropped-rule fraction and verify zero in-policy loss on a held-out target slice."""
    base = base_wordlist(corpus, size=base_size)
    profiles = wordlist_profiles(base)
    plan = analyze_ruleset(rules, policy, profiles=profiles)

    window = corpus[target_start : target_start + target_count]
    targets = {pw for pw in window if policy.satisfied_by(pw)}

    full_hits = _reached(base, rules, targets)
    kept_hits = _reached(base, plan.kept, targets)

    return RuleStaticProof(
        policy=policy,
        base_size=len(base),
        profiles=len(profiles),
        rules_total=plan.rules_total,
        rules_kept=len(plan.kept),
        targets=len(targets),
        full_cracks=len(full_hits & targets),
        kept_cracks=len(kept_hits & targets),
    )
