#!/usr/bin/env python3
"""Repo-root launcher — no install required."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "packages" / "ipcheck" / "src"))
sys.path.insert(0, str(ROOT / "apps" / "cli" / "src"))

from ipchecker.main import main

if __name__ == "__main__":
    raise SystemExit(main())
