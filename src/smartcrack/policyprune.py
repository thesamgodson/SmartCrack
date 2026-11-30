"""Policy keyspace pruning: drop the candidates a dict+rules attack generates that cannot satisfy
the target's enforced password policy, so hashcat spends its budget only on candidates that could
be the password.

Why this is offensive, and why it survives where rule-synthesis does not. On a slow or salted hash
(bcrypt, NetNTLMv2, Kerberos, WPA, KeePass, Office) the guess budget is tiny because every
candidate costs real GPU time, so a candidate that the policy makes impossible is pure waste. A
`-a 0` dict+rules attack has no way to refuse those candidates; it hashes `summer`, `Summer`,
`summer1` even against a target that enforces length 8 with four character classes. This module
removes them before the GPU sees them.

Zero-loss by construction. A `(base word, rule)` pair is pruned only when the rule is one this
engine executes exactly AND the resulting candidate provably violates the policy. Any rule whose
operators this engine cannot fully resolve is kept unconditionally, so a real crack is never
dropped. Unlike learning an org's mangle habit (which is read off the easy cracks and does not
transfer to the hard remainder), "this candidate is too short / lacks a required class" is a
logical fact that holds on every password the policy governs, easy or hard.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from smartcrack.plugins.rule_parser import apply_hashcat_rule

# Operators apply_hashcat_rule executes exactly. A rule using anything else is "unresolvable":
# we cannot compute its candidate, so we never prune on it.
_RESOLVABLE_SIMPLE = frozenset("lucrd:")
_CLASS_LETTER = {"l": "lower", "u": "upper", "d": "digit", "s": "special"}
_ALL_CLASSES = frozenset(_CLASS_LETTER.values())


def char_classes(text: str) -> frozenset[str]:
    """The Windows password-complexity categories present in a string.

    Windows counts FIVE categories (Passfilt.dll): lower, upper, digit, special (non-alphanumeric),
    and ``other`` for alphabetic characters that are neither upper nor lower case (many CJK, Thai and
    other scripts). Classifying a caseless letter as its own category, not as ``special``, is what
    stops a candidate that meets the policy through that category from being wrongly pruned.

    ``digit`` is base-10 ASCII 0-9 only, as a DC counts it. Python's ``str.isdigit()`` also matches
    superscripts (``²``) and other scripts' numerals (``٣``), which a DC buckets as
    non-alphanumeric (special); counting those as ``digit`` would drop a candidate a DC accepts.
    """
    found: set[str] = set()
    for ch in text:
        if "0" <= ch <= "9":
            found.add("digit")
        elif ch.islower():
            found.add("lower")
        elif ch.isupper():
            found.add("upper")
        elif ch.isalpha():
            found.add("other")  # caseless alphabetic: the fifth Windows category
        else:
            found.add("special")
    return frozenset(found)


def policy_len(candidate: str) -> int:
    """Length as a Windows DC counts it: UTF-16 code units (an astral character counts as two).

    This is never fewer than the code-point count, so a candidate is never pruned as "too short"
    when the domain controller would accept its length. For ASCII (almost every candidate) it equals
    ``len``, so the fast path pays nothing.
    """
    if candidate.isascii():
        return len(candidate)
    return len(candidate.encode("utf-16-le")) // 2


@dataclass(frozen=True)
class Policy:
    """An enforced password policy: minimum length, required classes, and a minimum class count.

    ``min_class_count`` expresses the Windows "N of 5 categories" complexity rule (counting the
    caseless-alphabetic category); ``required`` expresses a policy that names specific classes. A
    candidate must satisfy both. Length is counted in UTF-16 code units, as a DC does.
    """

    min_len: int
    required: frozenset[str]
    min_class_count: int

    def satisfied_by(self, candidate: str) -> bool:
        if policy_len(candidate) < self.min_len:
            return False
        classes = char_classes(candidate)
        if not self.required <= classes:
            return False
        return len(classes) >= self.min_class_count

    @property
    def label(self) -> str:
        if self.required:
            cls = "".join(sorted(k for k, v in _CLASS_LETTER.items() if v in self.required))
            return f"len>={self.min_len}, classes={cls}"
        if self.min_class_count:
            return f"len>={self.min_len}, {self.min_class_count} of 5 categories"
        return f"len>={self.min_len}"

    def predicate(self) -> Callable[[str], bool]:
        """A fast closure that decides ``satisfied_by`` for one candidate, for the streaming filter.

        It is exactly equivalent to :meth:`satisfied_by` (same five-category Unicode classification,
        same UTF-16 length, same required-class and class-count checks), but hoists the policy out of
        the hot loop and exits as soon as all five categories are seen.
        ``test_predicate_matches_satisfied_by`` fuzzes the two against each other, including caseless
        and astral characters, so the fast path can never drift from the reference.
        """
        min_len = self.min_len
        need_lower = "lower" in self.required
        need_upper = "upper" in self.required
        need_digit = "digit" in self.required
        need_special = "special" in self.required
        min_count = self.min_class_count

        def ok(candidate: str) -> bool:
            n = len(candidate) if candidate.isascii() else len(candidate.encode("utf-16-le")) // 2
            if n < min_len:
                return False
            has_lower = has_upper = has_digit = has_special = has_other = False
            for ch in candidate:
                if "0" <= ch <= "9":
                    has_digit = True
                elif ch.islower():
                    has_lower = True
                elif ch.isupper():
                    has_upper = True
                elif ch.isalpha():
                    has_other = True
                else:
                    has_special = True
                if has_lower and has_upper and has_digit and has_special and has_other:
                    break
            if (need_lower and not has_lower) or (need_upper and not has_upper):
                return False
            if (need_digit and not has_digit) or (need_special and not has_special):
                return False
            return has_lower + has_upper + has_digit + has_special + has_other >= min_count

        return ok


def _decoded_candidate(stripped: str) -> str | None:
    """The real candidate text to judge a policy against, or None to keep it unconditionally.

    hashcat emits ``$HEX[...]`` for candidates that contain bytes it will not print raw (control
    characters, non-ASCII, leading or trailing whitespace), and decodes that wrapper back to the
    real candidate when it reads the line again. So the policy must be judged on the decoded bytes,
    not the literal ``$HEX[...]`` text (which always carries ``$``, ``[``, ``H/E/X`` and hex digits
    and would otherwise be misjudged, breaking zero-loss). If the wrapped bytes are not valid UTF-8
    the candidate is non-text and cannot be proven to violate a text policy, so it is kept.
    """
    if stripped.startswith("$HEX[") and stripped.endswith("]"):
        inner = stripped[5:-1]
        try:
            return bytes.fromhex(inner).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return None  # malformed or binary: keep, never drop what we cannot read
    return stripped


def filter_stream(lines: Iterable[str], policy: Policy) -> Iterator[str]:
    """Yield only the candidate lines that satisfy ``policy``, preserving order.

    This is the faithful pruner: it is fed the candidate stream hashcat's own engine produces
    (``hashcat --stdout wordlist -r rules``), so every operator in the rule file is resolved by
    hashcat, not re-implemented here. It keeps the line exactly as received (including its newline
    and any ``$HEX[...]`` wrapper, which hashcat decodes downstream) and runs in constant memory, so
    it drops into a hashcat pipeline at any scale. Zero-loss by construction: a line is dropped only
    when its real (decoded) candidate provably violates the policy.
    """
    keep = policy.predicate()
    for line in lines:
        text = _decoded_candidate(line.rstrip("\n"))
        if text is None or keep(text):
            yield line


def parse_policy(spec: str) -> Policy:
    """Parse a policy spec: ``"<minlen>"``, ``"<minlen>:uld"`` or ``"<minlen>:3of4"``.

    Letters map l=lower, u=upper, d=digit, s=special. ``NofM`` requires any N of the Windows
    complexity categories (the common Active Directory default is ``8:3of4``). ``of4`` and ``of5``
    are accepted and treated the same: N distinct categories, counting the fifth caseless-alphabetic
    category, so a candidate that meets the policy through it is never pruned.
    """
    parts = spec.split(":", 1)
    try:
        min_len = int(parts[0])
    except ValueError as exc:
        raise ValueError(f"policy must start with a minimum length, got {spec!r}") from exc
    if min_len < 0:
        raise ValueError("minimum length cannot be negative")
    required: set[str] = set()
    min_count = 0
    if len(parts) == 2 and parts[1].strip():
        token = parts[1].strip().lower()
        match = re.fullmatch(r"(\d+)of[45]", token)
        if match:
            min_count = int(match.group(1))
            if not 0 <= min_count <= 5:
                raise ValueError("class count must be between 0 and 5")
        else:
            for ch in token:
                if ch not in _CLASS_LETTER:
                    raise ValueError(f"unknown class letter {ch!r}; use l, u, d, s or 'NofM'")
                required.add(_CLASS_LETTER[ch])
            min_count = len(required)
    return Policy(min_len, frozenset(required), min_count)


def rule_is_resolvable(rule: str) -> bool:
    """True iff every token in the rule is an operator ``apply_hashcat_rule`` executes exactly.

    Mirrors that function's parser. A rule with an operator it silently ignores (``s``, ``i``,
    ``o``, ``@`` ...) is unresolvable: its candidate cannot be computed, so it is never pruned.
    """
    i = 0
    while i < len(rule):
        ch = rule[i]
        if ch in _RESOLVABLE_SIMPLE:
            i += 1
        elif ch in "$^" and i + 1 < len(rule):
            i += 2
        elif ch == "T" and i + 1 < len(rule) and rule[i + 1] in "0123456789":
            # Toggle at a position apply_hashcat_rule can compute (single ASCII digit). hashcat
            # also encodes positions 10-35 as A-Z, which the engine cannot compute, so TA..TZ are
            # left unresolvable (kept in every sub-attack), never resolved via a crashing int('A').
            i += 2
        else:
            return False
    return True


@dataclass(frozen=True)
class Partition:
    """One sub-attack: a set of base words run against a shared subset of rules."""

    words: tuple[str, ...]
    rules: tuple[str, ...]

    @property
    def candidates(self) -> int:
        return len(self.words) * len(self.rules)


@dataclass(frozen=True)
class PrunedPlan:
    policy: Policy
    partitions: tuple[Partition, ...]
    full_candidates: int
    kept_candidates: int
    rules_total: int
    rules_unresolvable: int

    @property
    def pruned_candidates(self) -> int:
        return self.full_candidates - self.kept_candidates

    @property
    def pruned_fraction(self) -> float:
        return self.pruned_candidates / self.full_candidates if self.full_candidates else 0.0


def _kept_rules_for_word(
    word: str, resolvable: Sequence[str], unresolvable: Sequence[str], policy: Policy
) -> tuple[str, ...]:
    """The rules worth running on this word: every unresolvable rule, plus the resolvable rules
    whose candidate actually satisfies the policy. Pruning is thus never a false negative."""
    compliant = tuple(r for r in resolvable if policy.satisfied_by(apply_hashcat_rule(r, word)))
    return compliant + tuple(unresolvable)


def prune_attack(
    base_words: Iterable[str],
    rules: Sequence[str],
    policy: Policy,
    *,
    max_partitions: int = 24,
) -> PrunedPlan:
    """Split a ``base x rules`` attack into policy-compliant sub-attacks, dropping the candidates
    that provably cannot satisfy ``policy``.

    Base words that end up with the same worthwhile rule set are grouped into one partition. If more
    than ``max_partitions`` groups result, the smallest are merged into one catch-all whose rule set
    is the union of theirs (still lossless: a union only re-admits some impossible candidates, it
    never drops a possible one).
    """
    rules = list(rules)
    resolvable = [r for r in rules if rule_is_resolvable(r)]
    unresolvable = [r for r in rules if not rule_is_resolvable(r)]

    groups: dict[tuple[str, ...], list[str]] = defaultdict(list)
    for word in base_words:
        groups[_kept_rules_for_word(word, resolvable, unresolvable, policy)].append(word)

    base_count = sum(len(w) for w in groups.values())
    partitions = [Partition(tuple(words), ruleset) for ruleset, words in groups.items() if ruleset]
    partitions.sort(key=lambda p: p.candidates, reverse=True)
    partitions = _merge_tail(partitions, max_partitions)

    kept = sum(p.candidates for p in partitions)
    return PrunedPlan(
        policy=policy,
        partitions=tuple(partitions),
        full_candidates=base_count * len(rules),
        kept_candidates=kept,
        rules_total=len(rules),
        rules_unresolvable=len(unresolvable),
    )


def _merge_tail(partitions: list[Partition], max_partitions: int) -> list[Partition]:
    """Keep the largest partitions; fold the rest into one catch-all with the union of their rules."""
    if len(partitions) <= max_partitions:
        return partitions
    head, tail = partitions[: max_partitions - 1], partitions[max_partitions - 1 :]
    words: list[str] = []
    union: dict[str, None] = {}
    for part in tail:
        words.extend(part.words)
        for rule in part.rules:
            union.setdefault(rule, None)
    head.append(Partition(tuple(words), tuple(union)))
    return head


def write_plan(
    plan: PrunedPlan,
    out_dir: Path,
    *,
    hash_file: str,
    mode: int | None,
    prefix: str = "prune",
) -> list[str]:
    """Write each partition's wordlist and rule file, and return the hashcat command, in order."""
    out_dir.mkdir(parents=True, exist_ok=True)
    mode_str = str(mode) if mode is not None else "<mode>"
    commands: list[str] = []
    for idx, part in enumerate(plan.partitions):
        words_path = out_dir / f"{prefix}_{idx:02d}.txt"
        rules_path = out_dir / f"{prefix}_{idx:02d}.rule"
        words_path.write_text("\n".join(part.words) + "\n", encoding="utf-8")
        rules_path.write_text("\n".join(part.rules) + "\n", encoding="utf-8")
        commands.append(f"hashcat -m {mode_str} -a 0 {hash_file} {words_path} -r {rules_path}")
    return commands
