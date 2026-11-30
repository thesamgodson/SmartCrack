"""Tests for the local run log."""

from __future__ import annotations

import json
from pathlib import Path

from smartcrack.run_log import log_run


def test_appends_json_line_with_time(tmp_path: Path) -> None:
    log_run({"hash_type": "MD5", "found": True, "attempts": 10}, log_dir=tmp_path)
    lines = (tmp_path / "runs.log").read_text().splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["hash_type"] == "MD5"
    assert record["found"] is True
    assert "time" in record


def test_appends_multiple(tmp_path: Path) -> None:
    log_run({"found": False}, log_dir=tmp_path)
    log_run({"found": True}, log_dir=tmp_path)
    lines = (tmp_path / "runs.log").read_text().splitlines()
    assert len(lines) == 2
