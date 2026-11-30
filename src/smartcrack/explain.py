"""Explain why a cracked password fell: its base token, where that token came from, and the
structural habit (mangle) applied on top.

This is the provenance a red-teamer puts in an engagement writeup. Not just "emma2015! cracked"
but "the base is the target's child name, mangled with a capital, a four-digit year and a '!', a
pattern a dictionary-plus-rules attack already covers". The base decomposition reuses
`learning.infer_shape`, so the explainer and the learner agree on what a password's shape is.
"""

from __future__ import annotations

from dataclasses import dataclass

from smartcrack.learning import PasswordShape, infer_shape
from smartcrack.models import ExpandedProfile

# Expanded-profile fields to attribute a base token to, most personal first: a child-name hit is
# a sharper finding than a generational reference, so it wins when a token sits in several.
_CATEGORY_LABELS: tuple[tuple[str, str], ...] = (
    ("names", "target name"),
    ("nicknames", "nickname"),
    ("phonetic_variants", "phonetic variant of a name"),
    ("keywords_direct", "stated interest"),
    ("keywords_cultural", "cultural reference"),
    ("keywords_generational", "generational reference"),
    ("locale_slang", "local slang"),
)

_CASE_WORDS = {
    "lower": "lower case",
    "capitalize": "capitalised",
    "upper": "all caps",
    "mixed": "mixed case",
}


@dataclass(frozen=True)
class CrackExplanation:
    """Why one cracked password was reachable: base token, its source, and the mangle on top."""

    plaintext: str
    base: str | None  # the leading alpha run, or None when the password is not a single-token shape
    base_source: str  # friendly provenance label for the base
    shape: PasswordShape | None  # the structural mangle, or None
    mangle_summary: str  # human description of the mangle

    @property
    def headline(self) -> str:
        if self.base is None:
            return f"{self.plaintext}: structure not recognised (no single base token)"
        return f"{self.plaintext}: base '{self.base}' ({self.base_source}); {self.mangle_summary}"


def _leading_base(plaintext: str) -> str:
    i = 0
    while i < len(plaintext) and plaintext[i].isalpha():
        i += 1
    return plaintext[:i]


def _attribute(
    base: str,
    expanded: ExpandedProfile | None,
    wordlist_set: frozenset[str] | None,
) -> str:
    """Name where the base token came from: a profile category, the breach wordlist, or unknown."""
    low = base.lower()
    if expanded is not None:
        for field_name, label in _CATEGORY_LABELS:
            values = getattr(expanded, field_name, ())
            if any(low == str(v).lower() for v in values):
                return label
    if wordlist_set is not None and low in wordlist_set:
        return "breach wordlist"
    return "unknown source"


def _describe_shape(shape: PasswordShape) -> str:
    parts = [_CASE_WORDS.get(shape.case_style, shape.case_style)]
    if shape.separator:
        parts.append(f"separator '{shape.separator}'")
    if shape.number:
        parts.append(f"number '{shape.number}'")
    if shape.suffix:
        parts.append(f"suffix '{shape.suffix}'")
    if len(parts) == 1:
        return f"{parts[0]}, no mangle"
    return "mangle: " + " + ".join(parts)


def explain_crack(
    plaintext: str,
    expanded: ExpandedProfile | None = None,
    wordlist_set: frozenset[str] | None = None,
) -> CrackExplanation:
    """Explain one cracked password. Attribution uses the profile first, then the wordlist.

    ``expanded`` lets the base be traced to a person-specific category (a child name, a stated
    interest); ``wordlist_set`` traces it to the breach dictionary when no profile matches. Both
    are optional, so the explainer degrades to base-plus-mangle when neither is available.
    """
    shape = infer_shape(plaintext)
    if shape is None:
        return CrackExplanation(plaintext, None, "unrecognised structure", None, "no single base token")
    base = _leading_base(plaintext)
    source = _attribute(base, expanded, wordlist_set)
    return CrackExplanation(plaintext, base, source, shape, _describe_shape(shape))


def render_explanation(expl: CrackExplanation) -> str:
    """Plain-text provenance for a report or log, one finding per line."""
    if expl.base is None:
        return f"{expl.plaintext}: {expl.mangle_summary}"
    lines = [
        f"password : {expl.plaintext}",
        f"base     : {expl.base}  ({expl.base_source})",
        f"mangle   : {expl.mangle_summary}",
    ]
    return "\n".join(lines)
