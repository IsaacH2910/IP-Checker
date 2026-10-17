"""Interactive CLI: enter an IP or website, get the full report."""
from __future__ import annotations

import argparse
import os
import sys

from ipcheck import lookup
from ipcheck import output
from ipcheck.history import cmd_history
from ipcheck.output import bold, dim, say


def ask(prompt: str) -> str:
    sys.stdout.write(prompt)
    sys.stdout.flush()
    line = sys.stdin.readline()
    if line == "":
        raise EOFError
    return line.strip()


def interactive(socks: str | None = None) -> None:
    """Ask once, print the report, then exit."""
    print(bold("ipchecker") + " — enter an IP or website (blank = your IP)", flush=True)
    try:
        target = ask("\nIP or website: ")
    except (KeyboardInterrupt, EOFError):
        print()
        return
    if target.lower() in ("q", "quit", "exit"):
        return
    if target.lower() == "history":
        cmd_history()
        return
    try:
        lookup(target, socks=socks)
        say(dim("\nDone."))
    except (KeyboardInterrupt, EOFError):
        print("\n(cancelled)", flush=True)
    except Exception as e:
        print(f"Error: {e}", flush=True)


def main(argv: list[str] | None = None) -> int:
    try:
        sys.stdout.reconfigure(line_buffering=True)
        sys.stderr.reconfigure(line_buffering=True)
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        prog="ipchecker",
        description="Enter an IP or website — runs every available lookup",
    )
    parser.add_argument(
        "target",
        nargs="?",
        default=None,
        help="IP, domain, URL, .onion, or 'history'",
    )
    parser.add_argument("--no-color", action="store_true", help="disable colored output")
    parser.add_argument(
        "--socks",
        default=None,
        metavar="HOST:PORT",
        help="Tor SOCKS5 for .onion (default 127.0.0.1:9050; also IPCHECK_SOCKS / TOR_SOCKS)",
    )
    parser.add_argument(
        "-n",
        type=int,
        default=20,
        metavar="N",
        help="when target is history: show last N entries (default 20)",
    )
    parser.add_argument(
        "--clear",
        action="store_true",
        help="when target is history: clear saved lookups",
    )
    args = parser.parse_args(argv)

    if args.no_color:
        output.USE_COLOR = False
    elif os.name == "nt" and output.USE_COLOR:
        os.system("")

    if args.target is None:
        interactive(socks=args.socks)
    elif args.target.lower() == "history":
        cmd_history(args.n, args.clear)
    else:
        lookup(args.target, socks=args.socks)
    return 0
