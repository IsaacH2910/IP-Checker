# IP Checker

Monorepo for looking up everything about an IP or website.

Python and Rust implementations coexist:

```
packages/ipcheck/   # Python library
apps/cli/           # Python interactive CLI
crates/ipcheck/     # Rust library
apps/cli-rs/        # Rust CLI (ipchecker-rs)
```

## Run (Python)

```bash
# from repo root (no install needed)
python3 ipchecker.py
python3 ipchecker.py 8.8.8.8
python3 ipchecker.py https://example.com

# .onion via Tor SOCKS (default 127.0.0.1:9050; Tor Browser often uses 9150)
python3 ipchecker.py http://exampleonionaddress.onion
python3 ipchecker.py --socks 127.0.0.1:9150 http://exampleonionaddress.onion
```

Or with the package on `PYTHONPATH`:

```bash
PYTHONPATH=packages/ipcheck/src:apps/cli/src python3 -m ipchecker
```

### Install (optional)

With [uv](https://github.com/astral-sh/uv):

```bash
uv sync
uv run ipchecker
```

## Run (Rust)

```bash
# from repo root (no install needed — builds via cargo on first run)
./ipchecker-rs
./ipchecker-rs 8.8.8.8
./ipchecker-rs https://example.com
./ipchecker-rs --no-color example.com

# .onion via Tor SOCKS (default 127.0.0.1:9050; Tor Browser often uses 9150)
./ipchecker-rs http://exampleonionaddress.onion
./ipchecker-rs --socks 127.0.0.1:9150 http://exampleonionaddress.onion
```

Or with Cargo directly:

```bash
cargo run -p ipchecker-rs -- 8.8.8.8
```

Release build (faster subsequent `./ipchecker-rs` runs):

```bash
cargo build --release -p ipchecker-rs
./ipchecker-rs 1.1.1.1
```

## Package layout

| Path | Role |
|------|------|
| `packages/ipcheck` | Python core lookups (geo, DNS, WHOIS, web, TLS, blocklists, Tor/.onion) |
| `apps/cli` | Python prompt / one-shot CLI wrapping `ipcheck.lookup()` |
| `crates/ipcheck` | Rust library with the same lookup pipeline |
| `apps/cli-rs` | Rust CLI binary `ipchecker-rs` |

## History

Each successful lookup appends to `.ipchecker_history.json` at the repo root (gitignored). Override the path with `IPCHECK_HISTORY`.

```bash
python3 ipchecker.py history
python3 ipchecker.py history -n 50
python3 ipchecker.py history --clear

./ipchecker-rs history
./ipchecker-rs history -n 50
./ipchecker-rs history --clear
```

## Tor / `.onion`

`.onion` targets skip DNS, geo, WHOIS, RDAP, and blocklists. Traffic goes through Tor SOCKS5 with remote DNS (`socks5h`).

| Setting | Behavior |
|---------|----------|
| *(none)* | tries `127.0.0.1:9050` (Tor daemon), then `9150` (Tor Browser) |
| `--socks HOST:PORT` | that proxy only |
| `IPCHECK_SOCKS` / `TOR_SOCKS` | that proxy only |

Checks run over Tor: website metadata + TLS/security headers. Keep Tor or Tor Browser running.
