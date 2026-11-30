"""Infer the mangling shape of a cracked password: the habit, not the content.

A crack reveals how a base word was turned into a password: the case, an optional separator, a
trailing number, a special-character suffix. ``infer_shape`` reads that structure into a
``PasswordShape``, a dictionary-free object. The habit it carries is reused by the report
explainer (:mod:`smartcrack.explain`) and the org-rule compiler (:mod:`smartcrack.rulegen`); it
is structural only, never one target's secret.
"""

from __future__ import annotations

from dataclasses import dataclass


def _case_style(base: str) -> str:
    """Classify the base word's casing into the styles the ranker understands."""
    if base.islower():
        return "lower"
    if base.isupper():
        return "upper"
    if base[:1].isupper() and base[1:].islower():
        return "capitalize"
    return "mixed"


@dataclass(frozen=True)
class PasswordShape:
    """The reusable mangling shape of a cracked password: the habit, not the content."""

    case_style: str  # lower | capitalize | upper | mixed
    separator: str  # "" when the number abuts the base
    number: str  # trailing digit run, "" when absent
    suffix: str  # trailing special-character run, "" when absent


def infer_shape(plaintext: str) -> PasswordShape | None:
    """Decompose a cracked password into base + separator + number + suffix, or None.

    Only the dominant single-token shape is learned: a leading letter run, then an optional
    non-alphanumeric separator, an optional digit run, and an optional special-character tail.
    Anything else (a second word, leet inside the base, pure digits) teaches nothing here and
    returns None, so the caller never fabricates a habit from a password it cannot read.
    """
    if not plaintext or not plaintext[0].isalpha():
        return None
    i = 0
    while i < len(plaintext) and plaintext[i].isalpha():
        i += 1
    base, rest = plaintext[:i], plaintext[i:]

    j = len(rest)
    while j > 0 and not rest[j - 1].isalnum():
        j -= 1
    suffix, middle = rest[j:], rest[:j]

    k = 0
    while k < len(middle) and not middle[k].isalnum():
        k += 1
    separator, number = middle[:k], middle[k:]
    if number and not number.isdigit():
        return None  # letters in the middle: a second token, not our shape
    return PasswordShape(_case_style(base), separator, number, suffix)
