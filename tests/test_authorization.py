"""Tests for the authorisation acknowledgement."""

from __future__ import annotations

from pathlib import Path

import pytest

from smartcrack.authorization import (
    assert_authorized,
    is_acknowledged,
    record_acknowledgement,
)


def test_not_acknowledged_initially(tmp_path: Path) -> None:
    assert is_acknowledged(tmp_path) is False


def test_record_then_acknowledged(tmp_path: Path) -> None:
    record_acknowledgement(tmp_path)
    assert is_acknowledged(tmp_path) is True


def test_assume_yes_records_and_passes(tmp_path: Path) -> None:
    assert assert_authorized(assume_yes=True, cache_dir=tmp_path) is True
    assert is_acknowledged(tmp_path) is True


def test_already_acknowledged_passes_without_prompt(tmp_path: Path) -> None:
    record_acknowledgement(tmp_path)

    def _no(_: str) -> str:
        raise AssertionError("should not prompt once acknowledged")

    assert assert_authorized(cache_dir=tmp_path, interactive=True, prompt=_no) is True


def test_interactive_decline_raises(tmp_path: Path) -> None:
    with pytest.raises(PermissionError):
        assert_authorized(
            cache_dir=tmp_path, interactive=True, prompt=lambda _: "n", notify=lambda _: None
        )
    assert is_acknowledged(tmp_path) is False


def test_interactive_accept_records(tmp_path: Path) -> None:
    result = assert_authorized(
        cache_dir=tmp_path, interactive=True, prompt=lambda _: "y", notify=lambda _: None
    )
    assert result is True
    assert is_acknowledged(tmp_path) is True


def test_non_interactive_shows_notice_and_proceeds(tmp_path: Path) -> None:
    shown: list[str] = []
    result = assert_authorized(
        cache_dir=tmp_path, interactive=False, notify=shown.append
    )
    assert result is True
    assert shown and "authorised use only" in shown[0]
