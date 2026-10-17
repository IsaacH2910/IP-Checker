"""Lookup history persistence (JSON file in the repo by default)."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

from .output import say, section

HISTORY_NAME = ".ipchecker_history.json"
HISTORY_MAX = 500


def history_path() -> Path:
    """Resolve where history JSON is stored.

    Override with ``IPCHECK_HISTORY``. Otherwise prefer the monorepo root
    (directory with both ``Cargo.toml`` and ``pyproject.toml``), then cwd.
    """
    env = os.environ.get("IPCHECK_HISTORY")
    if env:
        return Path(env).expanduser()

    here = Path(__file__).resolve()
    for parent in here.parents:
        if (parent / "Cargo.toml").is_file() and (parent / "pyproject.toml").is_file():
            return parent / HISTORY_NAME
    return Path.cwd() / HISTORY_NAME


def history_add(target: str, ip: str, geo: dict | None = None) -> None:
    path = history_path()
    try:
        try:
            items = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(items, list):
                items = []
        except (OSError, ValueError):
            items = []
        geo = geo or {}
        items.append(
            {
                "time": time.strftime("%Y-%m-%d %H:%M:%S"),
                "target": target,
                "ip": ip,
                "country": geo.get("countryCode", "") or "",
                "isp": geo.get("isp", "") or "",
            }
        )
        path.write_text(json.dumps(items[-HISTORY_MAX:], indent=2) + "\n", encoding="utf-8")
    except OSError:
        pass


def cmd_history(n: int = 20, clear: bool = False) -> None:
    path = history_path()
    if clear:
        try:
            path.unlink()
            say(f"History cleared ({path}).")
        except OSError:
            say("No history to clear.")
        return
    try:
        items = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(items, list):
            raise ValueError("bad history shape")
    except (OSError, ValueError):
        say(f"No history yet (will write to {path}).")
        return
    section(f"History (last {min(n, len(items))} of {len(items)})")
    say(f"  file: {path}")
    for it in items[-n:][::-1]:
        line = (
            f"{it.get('time', '-')}  {str(it.get('target', '')):<28} "
            f"{str(it.get('ip', '')):<40} {str(it.get('country', '')):<3} {it.get('isp', '')}"
        )
        say("  " + line)
