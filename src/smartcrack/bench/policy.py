"""Proof harness for the v2 thesis: rules ranked on an org's own cracks reach that org's
remaining passwords in fewer guesses than rules ranked on the general population.

The experiment is a disjoint train/test split over one org, so it cannot be circular, and it runs
entirely on real breach plaintext with no GPU: applying a ranked rule file over a base wordlist in
Python produces the same ordered candidate stream as ``hashcat -a 0 base.txt -r rules.rule``, so
the guess index at which a password first appears is its real guesses-to-crack. We compare two
rule sets of the same size over the same base wordlist:

- org rules: synthesised from the org's TRAIN cracks (what mid-engagement you learn for free),
- generic rules: synthesised from a general-population sample (the stand-in for a stock rule set).

TRAIN and TEST are disjoint members of the same org, so they share the org's structural habit;
the org rules should rank that habit first while the generic rules rank the population's habit
first, which is the whole edge.
"""

from __future__ import annotations

import random
from collections.abc import Sequence
from dataclasses import dataclass
from statistics import median

from smartcrack.plugins.rule_parser import apply_hashcat_rule
from smartcrack.rulegen import synthesise_rules


@dataclass(frozen=True)
class ArmResult:
    name: str
    rules: int
    cracked: int
    total: int
    median_guesses_to_crack: float | None

    @property
    def crack_rate(self) -> float:
        return self.cracked / self.total if self.total else 0.0


@dataclass(frozen=True)
class PolicyExperiment:
    train_size: int
    test_size: int
    base_size: int
    budget: int
    top_k: int
    org: ArmResult
    baseline: ArmResult
    unique_to_org: int  # test passwords org cracked that the baseline did not, within budget
    overlap_median_org: float | None  # median guesses-to-crack on the passwords both cracked
    overlap_median_baseline: float | None


def _attack(
    base_words: Sequence[str], rules: Sequence[str], targets: set[str], budget: int
) -> dict[str, int]:
    """Guess index at which each target first appears, applying rules over the base wordlist.

    Candidate order matches ``hashcat -a 0 base -r rules``: outer loop the base word, inner loop
    the rule, so the index is ``word_index * len(rules) + rule_index``. Stops at ``budget``.
    """
    found: dict[str, int] = {}
    remaining = set(targets)
    idx = 0
    for word in base_words:
        for rule in rules:
            if idx >= budget:
                return found
            if remaining:
                candidate = apply_hashcat_rule(rule, word)
                if candidate in remaining:
                    found[candidate] = idx
                    remaining.discard(candidate)
            idx += 1
    return found


def _median_or_none(values: list[int]) -> float | None:
    return float(median(values)) if values else None


def run_policy_experiment(
    org_passwords: Sequence[str],
    baseline_rules: Sequence[str],
    base_words: Sequence[str],
    *,
    budget: int = 5_000_000,
    train_frac: float = 0.5,
    seed: int = 0,
    split: str = "random",
) -> PolicyExperiment:
    """Compare org-trained rules against a stock rule set on guesses-to-crack, on real plaintext.

    ``baseline_rules`` is a stock rule set (a best64-style file). The org rules are capped to the
    same count so both arms expand the same number of rules over the same base wordlist: the guess
    index ``word_index * n_rules + rule_index`` is then on one scale, an honest comparison.

    ``split`` selects how the org is divided. ``"random"`` is a random half/half, which shares the
    org's shape distribution between train and test. ``"difficulty"`` is the real engagement: train
    is the passwords the stock set already cracks for free (the easy ones), test is the remainder
    the stock set missed (the hard ones still open). The difficulty split is the honest test, and it
    is where rules learned from the easy cracks fail to transfer: see ``bench/RESULTS.md``.
    """
    org = list(dict.fromkeys(org_passwords))  # de-dup, keep order

    n = len(baseline_rules)
    if split == "difficulty":
        easy = _attack(base_words, list(baseline_rules), set(org), budget)
        train = [pw for pw in org if pw in easy]
        test = [pw for pw in org if pw not in easy]
    elif split == "random":
        random.Random(seed).shuffle(org)
        cut = int(len(org) * train_frac)
        train, test = org[:cut], org[cut:]
    else:
        raise ValueError(f"unknown split {split!r}; use 'random' or 'difficulty'")
    test_set = set(test)

    org_rules = [r.rule for r in synthesise_rules(train, top_k=n)] if train else []

    org_found = _attack(base_words, org_rules, test_set, budget)
    baseline_found = _attack(base_words, list(baseline_rules), test_set, budget)

    both = set(org_found) & set(baseline_found)
    return PolicyExperiment(
        train_size=len(train),
        test_size=len(test),
        base_size=len(base_words),
        budget=budget,
        top_k=n,
        org=ArmResult(
            "org rules", len(org_rules), len(org_found), len(test),
            _median_or_none(list(org_found.values())),
        ),
        baseline=ArmResult(
            "stock rules", len(baseline_rules), len(baseline_found), len(test),
            _median_or_none(list(baseline_found.values())),
        ),
        unique_to_org=len(set(org_found) - set(baseline_found)),
        overlap_median_org=_median_or_none([org_found[p] for p in both]),
        overlap_median_baseline=_median_or_none([baseline_found[p] for p in both]),
    )


# --- corpus helpers (real breach plaintext in, no PII) -------------------------------------


def passes_complexity_policy(pw: str, min_len: int = 8) -> bool:
    """A corporate-style complexity policy: length plus upper, lower, digit and special.

    Filtering a real breach list to this policy models one org, because an enforced policy is what
    gives a population a shared structural habit for the synthesiser to find.
    """
    if len(pw) < min_len:
        return False
    return (
        any(c.islower() for c in pw)
        and any(c.isupper() for c in pw)
        and any(c.isdigit() for c in pw)
        and any(not c.isalnum() for c in pw)
    )


def base_wordlist(passwords: Sequence[str], size: int, min_len: int = 3) -> list[str]:
    """The lowercase alpha base words to expand rules over, in corpus (frequency) order."""
    bases: list[str] = []
    seen: set[str] = set()
    for pw in passwords:
        low = pw.lower()
        if low.isalpha() and len(low) >= min_len and low not in seen:
            seen.add(low)
            bases.append(low)
            if len(bases) >= size:
                break
    return bases
