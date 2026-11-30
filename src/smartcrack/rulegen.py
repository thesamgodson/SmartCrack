"""Compile the passwords an engagement has already cracked into a ranked hashcat rule file.

This is the v2 core. Mid-engagement you crack the easy hashes with ``hashcat + rockyou +
OneRule`` for free; those cracks reveal how *this org* mangles a base word into a password. The
right offensive unit for that habit is not another wordlist, it is the *transform*: a hashcat
rule. ``Summer2024!`` and ``Winter2024!`` share one shape (capitalise, append ``2024``, append
``!``), which compiles to the single rule ``c$2$0$2$4$!``. Ranked by how many cracks each rule
explains, a few hundred rules encode the org's habit, and hashcat expands them over every base
word in rockyou (and the org token list) at GPU speed, reaching the hashes still open in far fewer
guesses than a generic rule set.

Why a rule and not a Python re-mangle loop (the old ``learning.py`` path): the rule file is what
hashcat consumes natively, so the cracking stays on the GPU. Why not PACK's ``rulegen``: PACK
anchors every rule to a spell-check dictionary word, so it cannot derive rules for the names and
org tokens that are the one edge the benchmark left standing. ``infer_shape`` is dictionary-free,
so it reads the habit off a name-based password just as well as a word-based one.
"""

from __future__ import annotations

import string
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass

from smartcrack.learning import PasswordShape, infer_shape

# Characters safe to append verbatim in a hashcat rule file: printable ASCII minus whitespace.
# A trailing space would be lost to the rule parser's line strip, so it is excluded.
_SAFE_APPEND = frozenset(set(string.printable) - set(string.whitespace))

_CASE_OP = {"lower": "l", "upper": "u", "capitalize": "c", "mixed": ""}


@dataclass(frozen=True)
class RankedRule:
    """One synthesised hashcat rule and how many observed cracks share its shape."""

    rule: str
    count: int


def shape_to_rule(shape: PasswordShape) -> str | None:
    """Compile a decomposed password shape into one hashcat rule string, or None.

    The case becomes a single case op (``l``/``u``/``c``; mixed case has no clean op and is left
    to the base word), then the separator, number and suffix are appended one character at a time
    with ``$``. Returns None when the shape carries no transform (mixed case, nothing appended) or
    when any character cannot be written to a rule file safely, so a broken rule is never emitted.
    """
    tail = f"{shape.separator}{shape.number}{shape.suffix}"
    if any(ch not in _SAFE_APPEND for ch in tail):
        return None
    ops = _CASE_OP.get(shape.case_style, "")
    ops += "".join(f"${ch}" for ch in tail)
    return ops or None


def synthesise_rules(
    cracked: Iterable[str], top_k: int | None = None
) -> list[RankedRule]:
    """Turn observed cracks into hashcat rules, most productive first.

    Each plaintext is decomposed by :func:`infer_shape` and compiled to a rule; equal rules are
    merged and their counts summed (the count is the number of cracks that rule reproduces, i.e.
    its measured yield on the cracked set), then sorted by yield. Ties break on the rule string so
    the output is deterministic and a smaller ``top_k`` is an exact prefix of a larger one.
    """
    counts: Counter[str] = Counter()
    for plaintext in cracked:
        shape = infer_shape(plaintext)
        if shape is None:
            continue
        rule = shape_to_rule(shape)
        if rule is not None:
            counts[rule] += 1
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    if top_k is not None:
        ranked = ranked[:top_k]
    return [RankedRule(rule, count) for rule, count in ranked]


def synthesise_masks(cracked: Iterable[str], top_k: int = 16) -> list[tuple[str, int]]:
    """Ranked hashcat masks for the digit tails the fixed-number rules cannot enumerate.

    A rule like ``c$2$0$2$4`` fixes one year; an arbitrary four-digit tail is cheaper as a hybrid
    mask (``-a 6`` word + ``?d?d?d?d``). This counts the digit-run lengths seen across the cracks
    and emits one ``?d`` mask per common length, most common first, to pair with the rule file.
    """
    lengths: Counter[int] = Counter()
    for plaintext in cracked:
        shape = infer_shape(plaintext)
        if shape is None or not shape.number:
            continue
        lengths[len(shape.number)] += 1
    ranked = sorted(lengths.items(), key=lambda kv: (-kv[1], kv[0]))[:top_k]
    return [("?d" * length, count) for length, count in ranked]


def write_rule_file(path, ranked: list[RankedRule], *, source: str = "observed cracks") -> int:
    """Write a hashcat-ready .rule file, most productive rule first. Returns the rule count.

    Lines starting with ``#`` are hashcat comments, so the provenance header is ignored by the
    cracker but readable by a human reviewing the artifact.
    """
    lines = [
        f"# SmartCrack synthesised rules from {source}",
        f"# {len(ranked)} rules, ranked by how many cracks each reproduces",
        "# usage: hashcat -m <mode> -a 0 still_open.txt <base_wordlist> -r this.rule",
    ]
    lines.extend(r.rule for r in ranked)
    text = "\n".join(lines) + "\n"
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return len(ranked)
