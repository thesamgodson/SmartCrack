"""Static ruleset analysis: decide, before expanding a rule file over a wordlist, which rules can
never produce a policy-satisfying candidate, and drop them from the rule file itself.

Why this is distinct from ``prune-filter``. The streaming filter prunes the expanded candidate
stream, so hashcat reads candidates from stdin: that breaks hashcat's native ``-a 0 wordlist -r``
pipeline, its ``--restore`` checkpoint, its Markov ordering and the on-GPU rule amplifier. Static
analysis instead shrinks the RULE FILE, so hashcat still runs ``-a 0 wordlist -r pruned.rule``
natively, with the amplifier and restore intact; it just carries fewer rules. The two compose: drop
the provably-useless rules here, then run the survivors natively (and add ``prune-filter`` on top if
the policy is ``NofM`` or length-only, where whole-rule dropping cannot fire).

Sound by construction. A rule is dropped only when, for every base word the attack can feed it, the
rule's output provably violates the policy's class requirements. The base word is abstracted to the
set of character classes it contains (lower, upper, digit, special, caseless-other); each operator
is folded over that set as an over-approximation (when a class could appear, it is kept in the set),
so a class the real output could contain is never dropped from the estimate, and a rule is removed
only when a required class is unreachable for it. With a wordlist the universe of base words is the
set of class profiles that wordlist actually holds (one pass, no per-rule expansion); with no
wordlist it is every possible base word (all five classes). Any rule whose operators this engine
cannot resolve is kept unconditionally, so no crack is ever lost.

Scope, stated honestly. This drops rules on CLASS requirements only. It never drops on length (the
resolvable operators only preserve or grow length, and a base word can be arbitrarily long), so a
length-only policy drops nothing here. An ``NofM`` policy drops nothing either: an arbitrary (or
merely class-rich) base word already meets the count. The win is a policy that names specific
required classes (e.g. ``8:ul`` or a PAM ``pwquality`` rule), where case-folding and class-poor
rules become provably useless; ``prune-filter`` covers the ``NofM`` and length cases per-candidate.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from smartcrack.policyprune import Policy, rule_is_resolvable

# The five character classes a policy can speak about. ``other`` is caseless-alphabetic (CJK, Thai,
# ...): it is never produced or removed by case folding, and a policy's ``required`` set never names
# it, so it only ever matters to ``min_class_count``.
ALL_CLASSES = frozenset({"lower", "upper", "digit", "special", "other"})
_CASED = frozenset({"lower", "upper"})


def char_class(ch: str) -> str:
    """The class of a single character, matching ``policyprune.char_classes``' five categories."""
    if "0" <= ch <= "9":
        return "digit"
    if ch.islower():
        return "lower"
    if ch.isupper():
        return "upper"
    if ch.isalpha():
        return "other"
    return "special"


def _foldcase(classes: frozenset[str], to: str) -> frozenset[str]:
    """Classes reachable after case-folding every cased letter to ``to`` (``"lower"``/``"upper"``).

    The opposite cased class becomes impossible; the target class becomes possible iff some cased
    letter was present. Digit, special and caseless ``other`` pass through unchanged.
    """
    opposite = "upper" if to == "lower" else "lower"
    out = classes - {opposite}
    if classes & _CASED:
        out = out | {to}
    return out


def reachable_classes(rule: str, seed: frozenset[str]) -> frozenset[str] | None:
    """An over-approximation of the classes ``rule``'s output can contain, over all base words whose
    class profile is ``seed``. ``None`` means the rule is unresolvable and must be kept.

    Over-approximation direction: an operator only ever adds a class to the set or removes one it can
    prove impossible (``l`` removes upper, ``u`` removes lower). So the true set of reachable classes
    is always a subset of this estimate, and "required class is absent from the estimate" implies it
    is genuinely unreachable.
    """
    if not rule_is_resolvable(rule):
        return None
    cur = seed
    i = 0
    while i < len(rule):
        ch = rule[i]
        if ch == "l":
            cur = _foldcase(cur, "lower")
            i += 1
        elif ch == "u":
            cur = _foldcase(cur, "upper")
            i += 1
        elif ch == "c":
            # capitalize: first char upper, rest lower -> both cases reachable if any letter is.
            if cur & _CASED:
                cur = cur | _CASED
            i += 1
        elif ch in "rd:":
            i += 1  # reverse / double / noop: class set is unchanged
        elif ch in "$^" and i + 1 < len(rule):
            cur = cur | {char_class(rule[i + 1])}
            i += 2
        elif ch == "T" and i + 1 < len(rule) and rule[i + 1] in "0123456789":
            # a toggle may flip a cased letter's case; conservatively admit both cases.
            if cur & _CASED:
                cur = cur | _CASED
            i += 2
        else:  # pragma: no cover - rule_is_resolvable already rejects anything else
            return None
    return cur


def _rule_can_satisfy(rule: str, policy: Policy, seeds: Sequence[frozenset[str]]) -> bool:
    """True if ``rule`` could satisfy ``policy`` for at least one base-word profile in ``seeds``
    (or if it is unresolvable). Length is not a drop criterion (see the module docstring)."""
    for seed in seeds:
        reach = reachable_classes(rule, seed)
        if reach is None:
            return True
        if policy.required <= reach and len(reach) >= policy.min_class_count:
            return True
    return False


def wordlist_profiles(words: Iterable[str]) -> frozenset[frozenset[str]]:
    """The distinct character-class profiles a wordlist contains, in one pass.

    This is the universe of base words static analysis reasons over for that wordlist: a rule is
    dropped only when it cannot satisfy the policy for ANY of these profiles. There are at most 32
    profiles, so this scans every word but each character only until its word's profile is complete.
    """
    profiles: set[frozenset[str]] = set()
    for word in words:
        found: set[str] = set()
        for ch in word:
            found.add(char_class(ch))
            if len(found) == len(ALL_CLASSES):
                break
        profiles.add(frozenset(found))
    return frozenset(profiles)


@dataclass(frozen=True)
class StaticPlan:
    """The outcome of analysing a rule file against a policy: which rules survive, which are dropped
    as provably useless, and the base-word universe the decision rests on."""

    policy: Policy
    kept: tuple[str, ...]
    dropped: tuple[str, ...]
    unresolvable_kept: int
    profiles: tuple[frozenset[str], ...]  # empty == base-word-independent (all classes assumed)

    @property
    def rules_total(self) -> int:
        return len(self.kept) + len(self.dropped)

    @property
    def dropped_fraction(self) -> float:
        return len(self.dropped) / self.rules_total if self.rules_total else 0.0

    @property
    def wordlist_aware(self) -> bool:
        return bool(self.profiles)


def analyze_ruleset(
    rules: Sequence[str],
    policy: Policy,
    *,
    profiles: Iterable[frozenset[str]] | None = None,
) -> StaticPlan:
    """Split ``rules`` into kept and provably-droppable, against ``policy``.

    ``profiles`` is the set of base-word class profiles to reason over (from
    :func:`wordlist_profiles`). When ``None`` the analysis is base-word-independent: it assumes a
    base word can contain every class, so it drops only rules that foreclose a required class no
    matter the input (the case-folding rules). Pass the wordlist's own profiles to drop the far
    larger set of rules that are useless for that specific wordlist (e.g. every non-capitalizing rule
    under ``8:ul`` on an all-lowercase list).
    """
    seeds = tuple(profiles) if profiles is not None else (ALL_CLASSES,)
    if not seeds:  # an empty wordlist yields no profiles; reason base-word-independently instead
        seeds = (ALL_CLASSES,)

    kept: list[str] = []
    dropped: list[str] = []
    unresolvable = 0
    for rule in rules:
        if not rule_is_resolvable(rule):
            unresolvable += 1
            kept.append(rule)
        elif _rule_can_satisfy(rule, policy, seeds):
            kept.append(rule)
        else:
            dropped.append(rule)

    seed_profiles = seeds if profiles is not None else ()
    return StaticPlan(
        policy=policy,
        kept=tuple(kept),
        dropped=tuple(dropped),
        unresolvable_kept=unresolvable,
        profiles=tuple(seed_profiles),
    )


def write_kept_rules(plan: StaticPlan, out_file: Path) -> None:
    """Write the surviving rules to ``out_file``, one per line, ready for ``hashcat -r``."""
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text("\n".join(plan.kept) + "\n", encoding="utf-8")
