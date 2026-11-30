"""Authorisation acknowledgement for an openly published offensive tool.

SmartCrack cracks passwords, which is legitimate only against systems the operator owns or
has written permission to test. This records a one-time acknowledgement and shows a notice,
so use stays on the authorised side. It never weakens the engine: an operator who confirms
authorisation (once, or with --authorized) is never asked again, and scripted runs are not
blocked, they are logged.
"""

from __future__ import annotations

import sys
from collections.abc import Callable
from pathlib import Path

NOTICE = (
    "SmartCrack is for authorised use only: systems you own or have written permission to "
    "test. Unauthorised password cracking is illegal."
)


def _ack_path(cache_dir: Path | None) -> Path:
    base = cache_dir if cache_dir is not None else Path.home() / ".smartcrack"
    return base / "authorization_acknowledged"


def is_acknowledged(cache_dir: Path | None = None) -> bool:
    return _ack_path(cache_dir).exists()


def record_acknowledgement(cache_dir: Path | None = None) -> None:
    path = _ack_path(cache_dir)
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.write_text("acknowledged\n")
    except OSError:
        pass


def assert_authorized(
    assume_yes: bool = False,
    cache_dir: Path | None = None,
    interactive: bool | None = None,
    prompt: Callable[[str], str] = input,
    notify: Callable[[str], None] = print,
) -> bool:
    """Ensure the operator has acknowledged authorised-only use.

    Returns ``True`` when the run may proceed. Raises :class:`PermissionError` only when an
    interactive operator declines. An already-acknowledged tool, or ``assume_yes`` (the
    ``--authorized`` flag or ``SMARTCRACK_AUTHORIZED``), passes and is remembered. A
    non-interactive run with neither shows the notice and proceeds, so pentest automation is
    not blocked while the use is still surfaced and (by the caller) logged.
    """
    if is_acknowledged(cache_dir):
        return True
    if assume_yes:
        record_acknowledgement(cache_dir)
        return True
    if interactive is None:
        interactive = sys.stdin.isatty()
    notify(NOTICE)
    if interactive:
        answer = prompt("Confirm you are authorised to test this target [y/N]: ").strip().lower()
        if answer not in ("y", "yes"):
            raise PermissionError("authorisation not confirmed")
        record_acknowledgement(cache_dir)
    return True
