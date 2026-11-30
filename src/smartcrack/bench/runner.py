"""Run the contestants over a dataset and aggregate the result.

For each case, every contestant's guess stream is walked until the password is found or the cap
is hit; the 1-based rank (or None) is recorded. The report then gives each contestant's hit@N
curve and the breach-residual: the share of cases the targeted cultural engine cracks within a
budget that the untargeted breach-dictionary attack does NOT, so a win is credited to the
cultural expansion only when it beats what a plain breach stack already clears.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from smartcrack.bench.contestants import Contestant
from smartcrack.bench.dataset import BenchCase
from smartcrack.bench.metric import HIT_THRESHOLDS, guesses_to_crack, hit_curve


@dataclass(frozen=True)
class CaseResult:
    """One case's outcome: the rank at which each contestant cracked it (None = miss)."""

    label: str
    password: str
    ranks: dict[str, int | None]


@dataclass(frozen=True)
class BenchReport:
    """Every case's ranks, plus the aggregate views the write-up needs."""

    contestants: tuple[str, ...]
    results: tuple[CaseResult, ...]

    def ranks_for(self, contestant: str) -> list[int | None]:
        return [result.ranks.get(contestant) for result in self.results]

    def hit_curves(self) -> dict[str, dict[int, float]]:
        """hit@N at every threshold, per contestant."""
        return {name: hit_curve(self.ranks_for(name)) for name in self.contestants}

    def breach_residual(self, targeted: str, breach_baseline: str, n: int) -> float:
        """Share of cases ``targeted`` cracks within ``n`` that ``breach_baseline`` does not.

        This is the honesty control: it isolates the passwords the cultural engine reaches
        sooner than a plain breach-dictionary attack, so breach-list overlap cannot inflate
        the claimed edge. 0.0 means the cultural win is entirely explained by the breach stack.
        """
        if not self.results:
            return 0.0
        residual = 0
        for result in self.results:
            targeted_rank = result.ranks.get(targeted)
            breach_rank = result.ranks.get(breach_baseline)
            cracked_by_cultural = targeted_rank is not None and targeted_rank <= n
            cracked_by_breach = breach_rank is not None and breach_rank <= n
            if cracked_by_cultural and not cracked_by_breach:
                residual += 1
        return residual / len(self.results)


def run_benchmark(
    cases: Sequence[BenchCase],
    contestants: Sequence[Contestant],
    cap: int = max(HIT_THRESHOLDS),
) -> BenchReport:
    """Walk every contestant's stream over every case and collect the ranks."""
    results: list[CaseResult] = []
    for case in cases:
        ranks: dict[str, int | None] = {}
        for contestant in contestants:
            ranks[contestant.name] = guesses_to_crack(
                contestant.stream(case, cap), case.password, cap
            )
        results.append(CaseResult(label=case.label, password=case.password, ranks=ranks))
    return BenchReport(
        contestants=tuple(c.name for c in contestants),
        results=tuple(results),
    )
