"""Local run log of cracking activity, for the authorised-use record.

Each cracking run appends one JSON line (time, hash type, outcome, attempts, phase) to a
local log. Plaintext is never written. A serious offensive tool keeps a record of what it
did; this is that record, local to the operator's machine.
"""

from __future__ import annotations

import json
import time
from pathlib import Path


def log_run(event: dict, log_dir: Path | None = None) -> None:
    """Append one event to the local run log, best effort (never raises)."""
    base = log_dir if log_dir is not None else Path.home() / ".smartcrack"
    path = base / "runs.log"
    record = {"time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), **event}
    try:
        base.mkdir(parents=True, exist_ok=True, mode=0o700)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record) + "\n")
    except OSError:
        pass
