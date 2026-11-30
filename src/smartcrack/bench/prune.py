"""Proof for the policy keyspace pruner: how much of a real dict+rules attack the target's policy
makes impossible, and that pruning it loses zero in-policy cracks. GPU-free, real breach data.

Applying a rule over a base word in Python produces the same candidate hashcat's `-a 0` engine
would, so the fraction of candidates that fail the policy is the fraction of GPU time a
policy-enforcing target wastes, and the zero-loss check is exact.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from smartcrack.bench.policy import base_wordlist
from smartcrack.plugins.rule_parser import apply_hashcat_rule
from smartcrack.policyprune import Policy, prune_attack


@dataclass(frozen=True)
class PruneProof:
    policy: Policy
    base_size: int
    rules: int
    full_candidates: int
    kept_candidates: int
    partitions: int
    targets: int
    full_cracks: int
    pruned_cracks: int

    @property
    def pruned_fraction(self) -> float:
        return 1 - self.kept_candidates / self.full_candidates if self.full_candidates else 0.0

    @property
    def lost_cracks(self) -> int:
        return self.full_cracks - self.pruned_cracks


def _reached(base_words: Sequence[str], rules: Sequence[str], targets: set[str]) -> set[str]:
    hit: set[str] = set()
    for word in base_words:
        for rule in rules:
            candidate = apply_hashcat_rule(rule, word)
            if candidate in targets:
                hit.add(candidate)
    return hit


def run_prune_proof(
    corpus: Sequence[str],
    rules: Sequence[str],
    policy: Policy,
    *,
    base_size: int,
    target_start: int = 200_000,
    target_count: int = 200_000,
) -> PruneProof:
    """Measure the pruned fraction and verify zero in-policy loss on a held-out target slice.

    The base wordlist is taken from the head of the corpus; the targets are real in-policy passwords
    from a later, disjoint slice, so a crack counted here is a genuine recovery, not a replay of the
    training words.
    """
    base = base_wordlist(corpus, size=base_size)
    plan = prune_attack(base, rules, policy)

    window = corpus[target_start : target_start + target_count]
    targets = {pw for pw in window if policy.satisfied_by(pw)}

    full_hits = _reached(base, rules, targets)
    pruned_hits: set[str] = set()
    for part in plan.partitions:
        pruned_hits |= _reached(part.words, part.rules, targets)

    return PruneProof(
        policy=policy,
        base_size=len(base),
        rules=len(rules),
        full_candidates=plan.full_candidates,
        kept_candidates=plan.kept_candidates,
        partitions=len(plan.partitions),
        targets=len(targets),
        full_cracks=len(full_hits & targets),
        pruned_cracks=len(pruned_hits & targets),
    )
