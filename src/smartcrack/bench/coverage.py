"""Cultural-token coverage study: the one test that kills or validates the thesis.

SmartCrack's whole claim is that an LLM turns an interest into a person-specific vocabulary a
wordlist does not hold, and that people actually use those tokens. That is a claim about the
expansion *mechanism*, upstream of the ranking problem, and it can be tested with no profiles,
no PII, and no circular simulator (the ground-truth tokens are real-world entities and their
usage is measured against a real breach corpus).

For each interest seed we ask three questions about its insider lexicon (the gazetteer):
  - recall: does the LLM expansion from the broad seed actually produce the token?
  - in-wild: does the token appear inside real breached passwords (so it is really used)?
  - gap: is the token absent from the baseline wordlist (so a plain attack cannot reach it)?

The decisive number is edge-recall: of the tokens that are used in the wild AND missed by the
wordlist (the ones that matter and that the baseline cannot reach), how many does cultural
expansion recover. Near zero kills the edge; high validates the mechanism. Rules cannot invent
a base word, so wordlist-absence of a base token is a fair proxy for wordlist+rules unreachable.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from smartcrack.models import ExpandedProfile, TargetProfile
from smartcrack.wordlist import file_candidates, resolve_wordlist

Expander = Callable[[TargetProfile], ExpandedProfile]

_FIXTURES = Path(__file__).parent / "fixtures"
DEFAULT_GAZETTEER = _FIXTURES / "gazetteer.json"

_ALPHA_RUN = re.compile(r"[a-z]+")
_MIN_RUN = 3  # ignore tiny alpha fragments that match by coincidence


def alpha_bases(text: str) -> set[str]:
    """The maximal lowercase letter-runs in ``text`` (>= _MIN_RUN long).

    A token counts as used in the wild only when it is a password's alpha *base*, not an
    accidental substring: this keeps "saka" from matching "osaka" or "mane" from "humane".
    """
    return {m.group() for m in _ALPHA_RUN.finditer(text.lower()) if len(m.group()) >= _MIN_RUN}


@dataclass(frozen=True)
class GazetteerEntry:
    """One interest and its real-world insider lexicon (the ground-truth tokens)."""

    seed: str
    keywords: tuple[str, ...]
    tokens: tuple[str, ...]


@dataclass(frozen=True)
class SeedCoverage:
    """Per-seed coverage: which gazetteer tokens were produced / used / missed by the baseline."""

    seed: str
    tokens: tuple[str, ...]
    produced: tuple[str, ...]  # tokens the LLM expansion generated
    in_wild: tuple[str, ...]  # tokens appearing inside real breached passwords
    wordlist_absent: tuple[str, ...]  # tokens not present as a standalone baseline entry
    recoverable: tuple[str, ...]  # in_wild AND wordlist_absent: real, and the baseline misses them
    recovered: tuple[str, ...]  # recoverable AND produced: expansion got what the baseline could not


@dataclass(frozen=True)
class RecoverableBand:
    """The tokens used in real passwords but absent from the baseline wordlist.

    This is the structural ceiling on the cultural edge for a given corpus: a token can only be a
    cultural win if it is used in the wild AND the baseline does not already hold it (rules cannot
    invent a base word). If this band is tiny or dominated by noise, no gazetteer can show a broad
    edge on that corpus, no matter how good the model. It is mined from the corpus alone, with no
    LLM and no hand-picking, so it is a fair, non-circular measure of the headroom that exists.
    """

    base_count: int  # distinct alpha bases seen inside the corpus passwords
    wordlist_count: int  # standalone baseline entries
    tokens: tuple[tuple[str, int], ...]  # (recoverable token, distinct-password count), freq desc

    @property
    def size(self) -> int:
        return len(self.tokens)

    def strong(self, min_len: int = 5, min_docs: int = 3) -> tuple[tuple[str, int], ...]:
        """The high-signal slice: word-like length, used in several distinct passwords.

        The raw band is mostly len-3 fragments and one-off noise; this slice is where a real
        cultural token would have to show up to matter.
        """
        return tuple((t, n) for t, n in self.tokens if len(t) >= min_len and n >= min_docs)


def recoverable_band(wordlist_path: str | Path | None = None) -> RecoverableBand:
    """Mine the recoverable band from a corpus: alpha bases used in the wild but not standalone.

    The corpus doubles as the baseline wordlist (as in the coverage study): a base is used in the
    wild when it is the alpha base of some password, and recoverable when it is not itself a
    standalone entry. Counts are distinct passwords, so a one-off fragment ranks below a real word.
    """
    resolved = resolve_wordlist(Path(wordlist_path) if wordlist_path else Path("100K.txt"))
    lines = tuple(file_candidates(resolved))
    wordlist_set = frozenset(line.lower() for line in lines)
    counts: dict[str, int] = {}
    for line in lines:
        for base in alpha_bases(line):
            counts[base] = counts.get(base, 0) + 1
    band = sorted(
        ((token, n) for token, n in counts.items() if token not in wordlist_set),
        key=lambda item: (-item[1], item[0]),
    )
    return RecoverableBand(base_count=len(counts), wordlist_count=len(wordlist_set), tokens=tuple(band))


@dataclass(frozen=True)
class CoverageReport:
    """Aggregate of the coverage study across all seeds."""

    seeds: tuple[SeedCoverage, ...]

    def _sum(self, attr: str) -> int:
        return sum(len(getattr(s, attr)) for s in self.seeds)

    @property
    def total_tokens(self) -> int:
        return self._sum("tokens")

    @property
    def recall(self) -> float:
        """Fraction of all gazetteer tokens the expansion produced (does it know the lexicon)."""
        return _ratio(self._sum("produced"), self.total_tokens)

    @property
    def in_wild_rate(self) -> float:
        """Fraction of gazetteer tokens that appear in real breached passwords (are they used)."""
        return _ratio(self._sum("in_wild"), self.total_tokens)

    @property
    def edge_recall(self) -> float:
        """THE number: of tokens used in the wild yet missed by the wordlist, the share the
        cultural expansion recovers. Near 0 means the edge is a story; high means it is real."""
        return _ratio(self._sum("recovered"), self._sum("recoverable"))


def _ratio(num: int, denom: int) -> float:
    return num / denom if denom else 0.0


def load_gazetteer(path: str | Path = DEFAULT_GAZETTEER) -> tuple[GazetteerEntry, ...]:
    """Load the pre-registered gazetteer of interests and their insider lexicons."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return tuple(
        GazetteerEntry(
            seed=str(entry["seed"]),
            keywords=tuple(entry.get("keywords", ())),
            tokens=tuple(str(t).lower() for t in entry.get("tokens", ())),
        )
        for entry in data.get("entries", ())
    )


def expanded_vocab(expanded: ExpandedProfile) -> set[str]:
    """Every vocabulary token the expansion produced, lowercased (seeds excluded: not tokens)."""
    categories = (
        expanded.names
        + expanded.nicknames
        + expanded.keywords_direct
        + expanded.keywords_cultural
        + expanded.keywords_generational
        + expanded.locale_slang
        + expanded.phonetic_variants
    )
    return {token.lower() for token in categories}


def seed_coverage(
    entry: GazetteerEntry,
    expander: Expander,
    corpus_bases: frozenset[str],
    wordlist_set: frozenset[str],
) -> SeedCoverage:
    """Measure one interest: run the expansion and score each gazetteer token three ways.

    ``corpus_bases`` is the set of alpha bases seen in real breached passwords (used-in-wild
    test); ``wordlist_set`` is the set of standalone baseline entries (reachability test). They
    are distinct queries, so a token can be used in the wild yet absent from the wordlist.
    """
    vocab = expanded_vocab(expander(TargetProfile(keywords=entry.keywords)))
    produced, in_wild, absent, recoverable, recovered = [], [], [], [], []
    for token in entry.tokens:
        is_produced = token in vocab
        is_wild = token in corpus_bases
        is_absent = token not in wordlist_set
        if is_produced:
            produced.append(token)
        if is_wild:
            in_wild.append(token)
        if is_absent:
            absent.append(token)
        if is_wild and is_absent:
            recoverable.append(token)
            if is_produced:
                recovered.append(token)
    return SeedCoverage(
        seed=entry.seed,
        tokens=entry.tokens,
        produced=tuple(produced),
        in_wild=tuple(in_wild),
        wordlist_absent=tuple(absent),
        recoverable=tuple(recoverable),
        recovered=tuple(recovered),
    )


def run_coverage(
    gazetteer: tuple[GazetteerEntry, ...],
    expander: Expander,
    wordlist_path: str | Path | None = None,
) -> CoverageReport:
    """Run the coverage study over every gazetteer entry against the baseline wordlist."""
    resolved = resolve_wordlist(Path(wordlist_path) if wordlist_path else Path("100K.txt"))
    lines = tuple(file_candidates(resolved))
    wordlist_set = frozenset(line.lower() for line in lines)
    corpus_bases: set[str] = set()
    for line in lines:
        corpus_bases.update(alpha_bases(line))
    frozen_bases = frozenset(corpus_bases)
    return CoverageReport(
        seeds=tuple(seed_coverage(entry, expander, frozen_bases, wordlist_set) for entry in gazetteer)
    )
