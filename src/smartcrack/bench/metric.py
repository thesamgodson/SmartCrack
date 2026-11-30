"""The metric: guesses-to-crack and hit@N.

An offensive run gets a tiny guess budget per account, so the number that matters is how far
down a contestant's ordered guess stream the real password sits. ``guesses_to_crack`` returns
that 1-based rank (or None if the password never appears within the cap), and ``hit_at_n``
turns a column of ranks into the fraction of accounts cracked within N guesses.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence

# The guess budgets the field reports at (an attacker's few guesses, up to a capped run).
HIT_THRESHOLDS: tuple[int, ...] = (100, 1_000, 10_000, 100_000)


def guesses_to_crack(stream: Iterable[str], password: str, cap: int) -> int | None:
    """Return the 1-based rank at which ``password`` first appears in ``stream``, else None.

    Stops after ``cap`` guesses so a long or infinite stream cannot hang the benchmark; a
    password past the cap counts as not cracked (None), which is the honest outcome for a run
    that would have exhausted its budget.
    """
    for rank, guess in enumerate(stream, start=1):
        if rank > cap:
            return None
        if guess == password:
            return rank
    return None


def hit_at_n(ranks: Sequence[int | None], n: int) -> float:
    """Fraction of cases whose password was cracked within ``n`` guesses (rank <= n)."""
    if not ranks:
        return 0.0
    hits = sum(1 for rank in ranks if rank is not None and rank <= n)
    return hits / len(ranks)


def hit_curve(ranks: Sequence[int | None]) -> dict[int, float]:
    """hit@N at every standard threshold, as {threshold: fraction}."""
    return {n: hit_at_n(ranks, n) for n in HIT_THRESHOLDS}
