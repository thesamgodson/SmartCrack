"""Benchmark dataset: (profile, password) pairs with provenance.

A targeted-cracking benchmark needs the password a real person chose *and* the profile an
attacker could have built about them. The headline number is only credible on a real dataset
(see ``fixtures/DATA-SOURCING.md``); this module just loads whatever pairs are dropped in.

Format is JSON Lines, one case per line:

    {"password": "Arsenal1990!", "label": "volunteer-07",
     "profile": {"first_name": "Daniel", "birthdate": "1990-05-02",
                 "keywords": ["arsenal", "football"], "special_numbers": ["10"]}}

``profile`` holds any subset of TargetProfile's fields; missing fields take their defaults.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from smartcrack.models import TargetProfile

# TargetProfile fields that may be a comma-list in the source; stored as tuples on the model.
_TUPLE_FIELDS = ("keywords", "special_numbers")
_STR_FIELDS = (
    "first_name", "last_name", "nickname", "birthdate",
    "partner_name", "partner_birthdate", "child_name", "pet_name",
)


@dataclass(frozen=True)
class BenchCase:
    """One benchmark pair: the password a person chose and the profile about them."""

    password: str
    profile: TargetProfile
    label: str = ""  # provenance (which dataset / which record), for the report and audit


def _profile_from_dict(data: dict) -> TargetProfile:
    """Build a TargetProfile from a dict, ignoring unknown keys and defaulting missing ones."""
    kwargs: dict[str, object] = {}
    for field in _STR_FIELDS:
        value = data.get(field)
        if isinstance(value, str):
            kwargs[field] = value
    for field in _TUPLE_FIELDS:
        value = data.get(field)
        if isinstance(value, (list, tuple)):
            kwargs[field] = tuple(str(v) for v in value)
        elif isinstance(value, str) and value:
            kwargs[field] = tuple(v.strip() for v in value.split(",") if v.strip())
    return TargetProfile(**kwargs)  # type: ignore[arg-type]


def parse_case(data: dict) -> BenchCase:
    """Parse one JSON object into a BenchCase. Raises ValueError if the password is missing."""
    password = data.get("password")
    if not isinstance(password, str) or not password:
        raise ValueError("benchmark case needs a non-empty 'password'")
    profile = _profile_from_dict(data.get("profile", {}))
    label = data.get("label", "")
    return BenchCase(password=password, profile=profile, label=str(label))


def iter_cases(path: str | Path) -> Iterator[BenchCase]:
    """Yield BenchCases from a JSON Lines file, skipping blank lines. Comments start with '#'."""
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            yield parse_case(json.loads(stripped))


def load_cases(path: str | Path) -> tuple[BenchCase, ...]:
    """Load every BenchCase from a JSON Lines file."""
    return tuple(iter_cases(path))
