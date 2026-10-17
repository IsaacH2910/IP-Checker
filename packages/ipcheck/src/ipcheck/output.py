"""Colored console output."""
from __future__ import annotations

import os
import re
import sys

USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
ANSI_RE = re.compile(r"\033\[[0-9;]*m")


def paint(text, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else str(text)


def good(t): return paint(t, "32")
def bad(t): return paint(t, "31")
def warn(t): return paint(t, "33")
def dim(t): return paint(t, "2")
def bold(t): return paint(t, "1")


def say(text="") -> None:
    print(text, flush=True)


def section(title: str) -> None:
    say(f"\n{bold('[' + title + ']')}")


def row(key: str, value, color=None) -> None:
    shown = color(str(value)) if color else str(value)
    say(f"  {key:<14}: {shown}")


def yes_no(v) -> str:
    return "yes" if v else "no"
